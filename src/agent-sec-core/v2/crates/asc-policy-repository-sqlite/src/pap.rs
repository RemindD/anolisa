//! PAP transactions; notifications and discovery threads run after commit.
use crate::{
    RepositoryError, SqlitePolicyRepository,
    records::{
        binding_ids, change_status, encode, finalize_scope, id, insert_scope, page, read_binding,
        read_policy, read_scope, receipt, save_binding,
    },
};
use asc_foundation_types::{ResourceId, Revision};
use asc_pap::{
    Page, PapError, PapRepository, PolicyRevisionState, PolicySnapshot, PolicySnapshotKind,
    ScopeDiscoverySeed,
};
use asc_policy_repository::{BindingIntentReceipt, BindingStateSnapshot, StoreError};
use asc_policy_types::{
    Validate,
    binding::{
        BindingInstance, BindingScope, BindingStatus, BindingView, ContainerIdentity,
        PreparedBinding,
    },
    policy::{DeploymentBackend, PreparedPolicy},
    process_discovery::ProcessIdentity,
    scope::{PreparedScope, ScopeSelector, ScopeStatus},
    target::{Failure, FailureKind},
};
use rusqlite::{OptionalExtension, params};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const AUTOMATIC_RECORD_LIMIT: usize = 4096;
pub(super) const AUTOMATIC_BYTE_LIMIT: usize = 16 * 1024 * 1024;
const AUTOMATIC_SOURCE_FILTER: &str = "json_extract(current_json,'$.template.language')='cedar'";

impl PapRepository for SqlitePolicyRepository {
    fn recheck_container_bindings(
        &self,
        key: &ResourceId,
    ) -> Result<Vec<BindingIntentReceipt>, PapError> {
        self.access(true, |tx| {
            let scope = read_scope(tx, key)?.ok_or(PapError::NotFound)?;
            if !matches!(
                scope.scope.selector,
                ScopeSelector::KubernetesContainerCgroup { .. }
            ) {
                return Err(PapError::Conflict.into());
            }
            let mut pending = Vec::new();
            for id in binding_ids(tx, key)? {
                let mut b = read_binding(tx, &id)?.ok_or(StoreError::Corrupt)?;
                // The enforcer reads trusted container objects at startup. A
                // replacement may now be registered even if its first attempt
                // was refused. Retry once on recovery, never on every Pod watch.
                let status = &b.binding.status;
                let registration_pending = status.phase == BindingStatus::ApplyFailed
                    && status.error.as_ref().is_some_and(|error| {
                        error.code == "AGENTSIGHT_TARGET_IDENTITY_UNAVAILABLE"
                    });
                if status.phase == BindingStatus::Ready || registration_pending {
                    change_status(&mut b, BindingStatus::PendingApply.into())?;
                    save_binding(tx, &b)?;
                    pending.push(receipt(&b));
                }
            }
            Ok(pending)
        })
        .map_err(RepositoryError::pap)
    }
    fn bootstrap_container_policy(&self, scope: &PreparedScope) -> Result<(), PapError> {
        asc_pap::validate_scope_assignment(scope)?;
        let [policy] = scope.policy_snapshots.as_slice() else {
            return Err(PapError::Conflict);
        };
        if !matches!(
            scope.selector,
            ScopeSelector::KubernetesContainerCgroup { .. }
        ) || policy.revision.get() != 1
            || scope.status != ScopeStatus::Active
        {
            return Err(PapError::Conflict);
        }
        asc_pap::validate_container_policy(policy)?;
        self.access(true, |tx| {
            if read_policy(tx, &policy.policy_id)?.is_some() {
                return Ok(());
            }
            let encoded = encode(policy)?;
            if asc_pap::is_automatic_source(policy) {
                check_automatic_capacity(tx, Some((&policy.policy_id, encoded.len())))?;
            }
            let active: usize = tx.query_row(
                "SELECT count(*) FROM scopes WHERE phase='ACTIVE'",
                [],
                |r| r.get(0),
            )?;
            if active >= asc_pap::MAX_ACTIVE_SCOPES {
                return Err(PapError::Unavailable.into());
            }
            tx.execute(
                "INSERT INTO policies VALUES(?1,1,?2)",
                params![policy.policy_id.as_str(), encoded],
            )?;
            insert_scope(tx, scope)?;
            advance_policy_generation(tx)?;
            Ok(())
        })
        .map_err(RepositoryError::pap)
    }
    fn put_policy(&self, policy: &PreparedPolicy) -> Result<PreparedPolicy, PapError> {
        if policy.deployment.is_some() {
            return Err(PapError::InvalidPolicy(
                asc_policy_types::ValidationError::new(
                    "deployment",
                    "authored Policies cannot contain deployment selections",
                ),
            ));
        }
        asc_pap::validate_policy_snapshot(policy)?;
        self.access(true, |tx| {
            let encoded = encode(policy)?;
            if encoded.len() > 1024 * 1024 {
                return Err(PapError::InvalidPolicy(
                    asc_policy_types::error::ValidationError::new(
                        "template",
                        "serialized policy exceeds 1 MiB",
                    ),
                )
                .into());
            }
            let current = read_policy(tx, &policy.policy_id)?;
            if current.as_ref().and_then(|s| s.current.as_ref()) == Some(policy) {
                return Ok(policy.clone());
            }
            let next = match current {
                Some(state) => state.last_allocated_revision.checked_next(),
                None => Revision::new(1),
            }
            .map_err(|_| StoreError::Invalid)?;
            if policy.revision != next {
                return Err(PapError::Conflict.into());
            }
            if asc_pap::is_automatic_source(policy) {
                check_automatic_capacity(tx, Some((&policy.policy_id, encoded.len())))?;
            }
            tx.execute(
                "INSERT INTO policies(policy_id,last_allocated_revision,current_json)
                 VALUES (?1,?2,?3) ON CONFLICT(policy_id) DO UPDATE SET
                 last_allocated_revision=excluded.last_allocated_revision,
                 current_json=excluded.current_json",
                params![policy.policy_id.as_str(), policy.revision.get(), encoded],
            )?;
            revise_container_scopes(tx, &policy.policy_id, Some(policy))?;
            advance_policy_generation(tx)?;
            Ok(policy.clone())
        })
        .map_err(RepositoryError::pap)
    }
    fn get_policy_revision_state(
        &self,
        key: &ResourceId,
    ) -> Result<Option<PolicyRevisionState>, PapError> {
        self.access(false, |tx| read_policy(tx, key))
            .map_err(RepositoryError::pap)
    }
    fn get_policy(&self, key: &ResourceId, revision: Revision) -> Result<PreparedPolicy, PapError> {
        self.get_policy_revision_state(key)?
            .and_then(|s| s.current)
            .filter(|p| p.revision == revision)
            .ok_or(PapError::NotFound)
    }
    fn current_policies(&self, ids: &[ResourceId]) -> Result<Vec<PreparedPolicy>, PapError> {
        if ids.is_empty() || ids.len() > 32 {
            return Err(PapError::InvalidPolicy(
                asc_policy_types::error::ValidationError::new("policyIds", "requires 1..32 IDs"),
            ));
        }
        self.access(false, |tx| {
            ids.iter()
                .map(|id| {
                    read_policy(tx, id)?
                        .and_then(|state| state.current)
                        .ok_or_else(|| PapError::NotFound.into())
                })
                .collect()
        })
        .map_err(RepositoryError::pap)
    }
    fn policy_generation(&self) -> Result<u64, PapError> {
        self.access(false, read_policy_generation)
            .map_err(RepositoryError::pap)
    }
    fn policy_snapshot(&self, kind: PolicySnapshotKind) -> Result<PolicySnapshot, PapError> {
        self.access(false, |tx| {
            let generation = read_policy_generation(tx)?;
            let policies = match kind {
                PolicySnapshotKind::AllCurrent => all_current_policies(tx)?,
                PolicySnapshotKind::Automatic => automatic_policies(tx)?,
            };
            Ok(PolicySnapshot {
                generation,
                policies,
            })
        })
        .map_err(RepositoryError::pap)
    }
    fn automatic_source_revisions(&self) -> Result<Vec<(ResourceId, Revision)>, PapError> {
        self.access(false, automatic_sources)
            .map_err(RepositoryError::pap)
    }
    fn list_policies(&self, limit: u32, offset: u32) -> Result<Page<PreparedPolicy>, PapError> {
        self.access(false, |tx| {
            let total = tx.query_row(
                "SELECT count(*) FROM policies WHERE current_json IS NOT NULL",
                [],
                |r| r.get(0),
            )?;
            let keys: Vec<String> = tx
                .prepare(
                    "SELECT policy_id FROM policies WHERE current_json IS NOT NULL
                 ORDER BY policy_id LIMIT ?1 OFFSET ?2",
                )?
                .query_map(params![limit, offset], |r| r.get(0))?
                .collect::<Result<_, _>>()?;
            page(
                total,
                keys.into_iter().map(|key| {
                    read_policy(tx, &id(key)?)?
                        .and_then(|p| p.current)
                        .ok_or(StoreError::Corrupt.into())
                }),
            )
        })
        .map_err(RepositoryError::pap)
    }
    fn delete_policy_revision(
        &self,
        key: &ResourceId,
        revision: Revision,
    ) -> Result<PreparedPolicy, PapError> {
        self.access(true, |tx| {
            let current = read_policy(tx, key)?
                .and_then(|p| p.current)
                .filter(|p| p.revision == revision)
                .ok_or(PapError::NotFound)?;
            tx.execute(
                "UPDATE policies SET current_json=NULL WHERE policy_id=?1",
                [key.as_str()],
            )?;
            revise_container_scopes(tx, key, None)?;
            advance_policy_generation(tx)?;
            Ok(current)
        })
        .map_err(RepositoryError::pap)
    }
    fn put_scope(&self, scope: &PreparedScope) -> Result<PreparedScope, PapError> {
        asc_pap::validate_scope_assignment(scope)?;
        self.access(true, |tx| {
            if scope.status != ScopeStatus::Active || read_scope(tx, &scope.scope_id)?.is_some() {
                return Err(PapError::Conflict.into());
            }
            for policy in &scope.policy_snapshots {
                let original = read_policy(tx, &policy.policy_id)?
                    .and_then(|s| s.current)
                    .filter(|p| p.revision == policy.revision)
                    .ok_or(PapError::ReferencedPolicyRevisionNotFound)?;
                if matches!(
                    scope.selector,
                    ScopeSelector::KubernetesContainerCgroup { .. }
                ) {
                    asc_pap::validate_container_policy(&original)?;
                }
                if asc_pap::manual_snapshot(original.clone())? != *policy {
                    return Err(PapError::ReferencedPolicyRevisionNotFound.into());
                }
                if original.template != policy.template {
                    // A mixed manual assignment pins a projection. Keep its full
                    // authored source even if the head is subsequently replaced.
                    tx.execute(
                        "INSERT INTO cedar_source_history(policy_id,revision,source_json)
                        VALUES(?1,?2,json_extract(?3,'$.template')) ON CONFLICT DO NOTHING",
                        params![
                            original.policy_id.as_str(),
                            original.revision.get(),
                            encode(&original)?
                        ],
                    )?;
                }
            }
            let count: usize = tx.query_row(
                "SELECT count(*) FROM scopes WHERE phase='ACTIVE'",
                [],
                |r| r.get(0),
            )?;
            if count >= asc_pap::MAX_ACTIVE_SCOPES {
                return Err(PapError::Unavailable.into());
            }
            insert_scope(tx, scope)?;
            #[cfg(feature = "fault-injection")]
            fail::fail_point!("policy.sqlite.scope.inserted");
            Ok(scope.clone())
        })
        .map_err(RepositoryError::pap)
    }
    fn validate_automatic_scopes(
        &self,
        updates: &asc_pap::ScopePublication,
        sources: &[(ResourceId, Revision)],
    ) -> Result<(), PapError> {
        self.transaction(crate::TransactionMode::Preview, |tx| {
            apply_automatic_scopes(tx, updates, sources)
        })
        .map_err(RepositoryError::pap)
    }
    fn replace_automatic_scopes(
        &self,
        updates: &asc_pap::ScopePublication,
        sources: &[(ResourceId, Revision)],
    ) -> Result<(), PapError> {
        self.access(true, |tx| apply_automatic_scopes(tx, updates, sources))
            .map_err(RepositoryError::pap)
    }
    fn delete_automatic_scope(
        &self,
        expected: &PreparedScope,
        sources: &[(ResourceId, Revision)],
    ) -> Result<PreparedScope, PapError> {
        self.access(true, |tx| {
            check_sources(tx, sources)?;
            let mut scope = read_scope(tx, &expected.scope_id)?
                .ok_or(PapError::NotFound)?
                .scope;
            if &scope != expected || scope.automatic_backend().is_none() {
                return Err(PapError::Conflict.into());
            }
            scope.status = ScopeStatus::Deleting;
            tx.execute(
                "UPDATE scopes SET phase='DELETING' WHERE scope_id=?1",
                [scope.scope_id.as_str()],
            )?;
            Ok(scope)
        })
        .map_err(RepositoryError::pap)
    }
    fn withdraw_superseded_files(
        &self,
        expected: &PreparedScope,
    ) -> Result<Vec<BindingIntentReceipt>, PapError> {
        self.access(true, |tx| {
            let key = &expected.scope_id;
            let row = read_scope(tx, key)?.ok_or(PapError::NotFound)?;
            let mut scope = row.scope;
            if &scope != expected
                || scope.status != ScopeStatus::Active
                || scope.automatic_backend() != Some(DeploymentBackend::ActPlane)
            {
                return Err(PapError::Conflict.into());
            }
            let mut obsolete = BTreeSet::new();
            for policy in &scope.policy_snapshots {
                let head = read_policy(tx, &policy.policy_id)?.and_then(|s| s.current);
                if head.is_none_or(|head| head.revision != policy.revision) {
                    obsolete.insert(policy.policy_id.clone());
                }
            }
            scope
                .policy_snapshots
                .retain(|p| !obsolete.contains(&p.policy_id));
            if scope.policy_snapshots.is_empty() {
                tx.execute(
                    "UPDATE scopes SET phase='DELETING' WHERE scope_id=?1",
                    [key.as_str()],
                )?;
            } else if !obsolete.is_empty() {
                let generation = row
                    .generation
                    .and_then(|n| n.checked_add(1))
                    .ok_or(StoreError::Corrupt)?;
                crate::records::replace_scope_assignment(tx, &scope, generation)?;
            }
            let mut changed = Vec::new();
            for id in binding_ids(tx, key)? {
                let mut binding = read_binding(tx, &id)?.ok_or(StoreError::Corrupt)?;
                // A restart can interrupt delivery after the Scope advanced but before
                // discovery updated its Bindings. Only an exact current member may stay.
                let assigned = &binding.binding.spec.policy;
                let current = scope
                    .policy_snapshots
                    .iter()
                    .any(|p| p.policy_id == assigned.policy_id && p.revision == assigned.revision);
                if !current && retire(&mut binding)? {
                    save_binding(tx, &binding)?;
                    changed.push(receipt(&binding));
                }
            }
            Ok(changed)
        })
        .map_err(RepositoryError::pap)
    }
    fn get_scope(&self, key: &ResourceId) -> Result<PreparedScope, PapError> {
        self.access(false, |tx| {
            Ok(read_scope(tx, key)?.ok_or(PapError::NotFound)?.scope)
        })
        .map_err(RepositoryError::pap)
    }
    fn list_scopes(&self, limit: u32, offset: u32) -> Result<Page<PreparedScope>, PapError> {
        self.access(false, |tx| {
            let total = tx.query_row("SELECT count(*) FROM scopes", [], |r| r.get(0))?;
            let keys: Vec<String> = tx
                .prepare("SELECT scope_id FROM scopes ORDER BY scope_id LIMIT ?1 OFFSET ?2")?
                .query_map(params![limit, offset], |r| r.get(0))?
                .collect::<Result<_, _>>()?;
            page(
                total,
                keys.into_iter()
                    .map(|key| Ok(read_scope(tx, &id(key)?)?.ok_or(StoreError::Corrupt)?.scope)),
            )
        })
        .map_err(RepositoryError::pap)
    }
    fn scan_scopes(
        &self,
        after: Option<&ResourceId>,
        limit: usize,
    ) -> Result<Vec<PreparedScope>, PapError> {
        if limit == 0 || limit > 1000 {
            return Err(PapError::Persistence);
        }
        self.access(false, |tx| {
            let keys: Vec<String> = tx
                .prepare(
                    "SELECT scope_id FROM scopes WHERE (?1 IS NULL OR scope_id>?1)
                 ORDER BY scope_id LIMIT ?2",
                )?
                .query_map(params![after.map(ResourceId::as_str), limit], |r| r.get(0))?
                .collect::<Result<_, _>>()?;
            keys.into_iter()
                .map(|key| Ok(read_scope(tx, &id(key)?)?.ok_or(StoreError::Corrupt)?.scope))
                .collect()
        })
        .map_err(RepositoryError::pap)
    }
    fn scope_discovery_seed(&self, key: &ResourceId) -> Result<ScopeDiscoverySeed, PapError> {
        self.access(false, |tx| {
            let scope = read_scope(tx, key)?.ok_or(PapError::NotFound)?;
            let mut instances = BTreeSet::new();
            for key in binding_ids(tx, key)? {
                let binding = read_binding(tx, &key)?.ok_or(StoreError::Corrupt)?.binding;
                if matches!(
                    binding.status.phase,
                    BindingStatus::PendingApply
                        | BindingStatus::Applying
                        | BindingStatus::Ready
                        | BindingStatus::ApplyFailed
                ) {
                    instances.extend(binding.spec.scope.instance.process().cloned());
                }
            }
            Ok(ScopeDiscoverySeed {
                scope: scope.scope,
                pinned_process: scope.pin,
                instances: instances.into_iter().collect(),
            })
        })
        .map_err(RepositoryError::pap)
    }
    fn begin_scope_delete(&self, key: &ResourceId) -> Result<Option<PreparedScope>, PapError> {
        self.access(true, |tx| {
            let Some(mut scope) = read_scope(tx, key)? else {
                return Ok(None);
            };
            scope.scope.status = ScopeStatus::Deleting;
            tx.execute(
                "UPDATE scopes SET phase='DELETING' WHERE scope_id=?1",
                [key.as_str()],
            )?;
            Ok(Some(scope.scope))
        })
        .map_err(RepositoryError::pap)
    }
    fn finish_scope_discovery(
        &self,
        key: &ResourceId,
    ) -> Result<Vec<BindingIntentReceipt>, PapError> {
        self.access(true, |tx| {
            let Some(scope) = read_scope(tx, key)? else {
                return Ok(Vec::new());
            };
            if scope.scope.status != ScopeStatus::Deleting {
                return Err(PapError::Conflict.into());
            }
            tx.execute(
                "UPDATE scopes SET discovery_stopped=1 WHERE scope_id=?1",
                [key.as_str()],
            )?;
            #[cfg(feature = "fault-injection")]
            fail::fail_point!("policy.sqlite.discovery.stopped");
            let mut changed = Vec::new();
            for key in binding_ids(tx, key)? {
                let mut binding = read_binding(tx, &key)?.ok_or(StoreError::Corrupt)?;
                if retire(&mut binding)? {
                    save_binding(tx, &binding)?;
                    #[cfg(feature = "fault-injection")]
                    fail::fail_point!("policy.sqlite.discovery.binding_retired");
                    changed.push(receipt(&binding));
                }
            }
            finalize_scope(tx, key)?;
            Ok(changed)
        })
        .map_err(RepositoryError::pap)
    }
    fn scope_execution_ready_to_release(&self, key: &ResourceId) -> Result<bool, PapError> {
        self.access(false, |tx| {
            let Some(scope) = read_scope(tx, key)? else {
                return Ok(false);
            };
            Ok(scope.execution_pending
                && scope.scope.status == ScopeStatus::Deleting
                && scope.discovery_stopped
                && binding_ids(tx, key)?.is_empty())
        })
        .map_err(RepositoryError::pap)
    }
    fn finish_scope_execution(&self, key: &ResourceId) -> Result<(), PapError> {
        self.access(true, |tx| crate::records::confirm_scope_execution(tx, key))
            .map_err(RepositoryError::pap)
    }
    fn sync_scope_instances(
        &self,
        key: &ResourceId,
        instances: &[ProcessIdentity],
    ) -> Result<Vec<BindingIntentReceipt>, PapError> {
        self.sync_observed_scope_instances(key, instances, &std::collections::BTreeMap::new(), None)
    }
    fn automatic_scope_generation(&self, key: &ResourceId) -> Result<Option<u64>, PapError> {
        self.access(false, |tx|{
            let generation=tx.query_row("SELECT json_extract(assignment_json,'$.generation') FROM scopes WHERE scope_id=?1 AND phase='ACTIVE'",[key.as_str()],|row|row.get(0))
                .optional()?.ok_or(PapError::NotFound)?;
            Ok(generation)
        }).map_err(RepositoryError::pap)
    }
    fn sync_observed_scope_instances(
        &self,
        key: &ResourceId,
        instances: &[ProcessIdentity],
        uids: &std::collections::BTreeMap<ProcessIdentity, u32>,
        generation: Option<u64>,
    ) -> Result<Vec<BindingIntentReceipt>, PapError> {
        self.sync_subjects(
            key,
            &instances
                .iter()
                .cloned()
                .map(BindingInstance::Process)
                .collect::<Vec<_>>(),
            uids,
            generation,
            false,
        )
    }
    fn sync_container_instance(
        &self,
        key: &ResourceId,
        instance: Option<&ContainerIdentity>,
        generation: Option<u64>,
    ) -> Result<Vec<BindingIntentReceipt>, PapError> {
        self.sync_subjects(
            key,
            &instance
                .cloned()
                .map(BindingInstance::KubernetesContainerCgroup)
                .into_iter()
                .collect::<Vec<_>>(),
            &BTreeMap::new(),
            generation,
            true,
        )
    }
    fn retry_scope(&self, key: &ResourceId) -> Result<Vec<BindingIntentReceipt>, PapError> {
        self.access(true, |tx| {
            read_scope(tx, key)?.ok_or(PapError::NotFound)?;
            let mut changed = Vec::new();
            for key in binding_ids(tx, key)? {
                let mut binding = read_binding(tx, &key)?.ok_or(StoreError::Corrupt)?;
                let phase = match binding.binding.status.phase {
                    BindingStatus::ApplyFailed
                        if binding
                            .binding
                            .status
                            .error
                            .as_ref()
                            .is_none_or(|e| e.code != Failure::FILE_REVISION_SUPERSEDED) =>
                    {
                        BindingStatus::PendingApply
                    }
                    BindingStatus::DeleteFailed => BindingStatus::PendingDelete,
                    _ => continue,
                };
                let mut status = binding.binding.status.clone();
                status.phase = phase;
                status.error = None;
                change_status(&mut binding, status)?;
                save_binding(tx, &binding)?;
                changed.push(receipt(&binding));
            }
            Ok(changed)
        })
        .map_err(RepositoryError::pap)
    }
    fn fail_pending_binding(
        &self,
        expected: &BindingIntentReceipt,
        reason: asc_pap::EnqueueError,
    ) -> Result<bool, PapError> {
        self.access(true, |tx| {
            let phase = match expected.binding.status.phase {
                BindingStatus::PendingApply => BindingStatus::ApplyFailed,
                BindingStatus::PendingDelete => BindingStatus::DeleteFailed,
                _ => return Err(PapError::Conflict.into()),
            };
            let Some(mut current) = read_binding(tx, &expected.binding.spec.binding_id)? else {
                return Ok(false);
            };
            if receipt(&current) != *expected {
                return Ok(false);
            }
            let mut status = current.binding.status.clone();
            status.phase = phase;
            status.error = Some(reason.failure());
            change_status(&mut current, status)?;
            save_binding(tx, &current)?;
            Ok(true)
        })
        .map_err(RepositoryError::pap)
    }
    fn get_binding_snapshot(&self, key: &ResourceId) -> Result<BindingStateSnapshot, PapError> {
        self.access(false, |tx| {
            read_binding(tx, key)?.ok_or(PapError::NotFound.into())
        })
        .map_err(RepositoryError::pap)
    }
    fn list_bindings(&self, limit: u32, offset: u32) -> Result<Page<BindingView>, PapError> {
        self.access(false, |tx| {
            let total = tx.query_row("SELECT count(*) FROM bindings", [], |r| r.get(0))?;
            let keys: Vec<String> = tx
                .prepare("SELECT binding_id FROM bindings ORDER BY binding_id LIMIT ?1 OFFSET ?2")?
                .query_map(params![limit, offset], |r| r.get(0))?
                .collect::<Result<_, _>>()?;
            page(
                total,
                keys.into_iter().map(|key| {
                    Ok(read_binding(tx, &id(key)?)?
                        .ok_or(StoreError::Corrupt)?
                        .binding)
                }),
            )
        })
        .map_err(RepositoryError::pap)
    }
}

pub(crate) fn read_policy_generation(
    tx: &rusqlite::Transaction<'_>,
) -> Result<u64, RepositoryError> {
    tx.query_row(
        "SELECT generation FROM policy_generation WHERE singleton=1",
        [],
        |row| row.get(0),
    )
    .optional()?
    .ok_or(StoreError::Corrupt.into())
}

fn advance_policy_generation(tx: &rusqlite::Transaction<'_>) -> Result<(), RepositoryError> {
    if tx.execute(
        "UPDATE policy_generation SET generation=generation+1 WHERE singleton=1",
        [],
    )? != 1
    {
        return Err(StoreError::Corrupt.into());
    }
    Ok(())
}

fn all_current_policies(
    tx: &rusqlite::Transaction<'_>,
) -> Result<Vec<PreparedPolicy>, RepositoryError> {
    let mut statement = tx.prepare(
        "SELECT policy_id FROM policies WHERE current_json IS NOT NULL ORDER BY policy_id",
    )?;
    let keys = statement.query_map([], |row| row.get::<_, String>(0))?;
    let mut policies = Vec::new();
    let mut bytes = 0;
    for key in keys {
        let policy = read_policy(tx, &id(key?)?)?
            .and_then(|state| state.current)
            .ok_or(StoreError::Corrupt)?;
        bytes += encode(&policy)?.len();
        // Bound one in-process snapshot, failing closed rather than dropping members.
        if policies.len() >= 4096 || bytes > 16 * 1024 * 1024 {
            return Err(
                PapError::InvalidPolicy(asc_policy_types::error::ValidationError::new(
                    "authorizationPolicies",
                    "current policy snapshot exceeds 4096 records or 16 MiB",
                ))
                .into(),
            );
        }
        policies.push(policy);
    }
    Ok(policies)
}
fn automatic_policies(
    tx: &rusqlite::Transaction<'_>,
) -> Result<Vec<PreparedPolicy>, RepositoryError> {
    check_automatic_capacity(tx, None)?;
    automatic_sources(tx)?
        .into_iter()
        .map(|(key, _)| {
            read_policy(tx, &key)?
                .and_then(|state| state.current)
                .ok_or(StoreError::Corrupt.into())
        })
        .collect()
}

// Preview and commit exercise the same SQL constraints and complete source CAS.
fn apply_automatic_scopes(
    tx: &rusqlite::Transaction<'_>,
    updates: &asc_pap::ScopePublication,
    sources: &[(ResourceId, Revision)],
) -> Result<(), RepositoryError> {
    check_sources(tx, sources)?;
    let mut added = false;
    for (id, update) in updates {
        let current = read_scope(tx, id)?;
        if current.as_ref().map(|row| &row.scope) != update.expected.as_ref()
            || update.expected.as_ref().is_some_and(|scope| {
                scope.status != ScopeStatus::Active || scope.automatic_backend().is_none()
            })
        {
            return Err(PapError::Conflict.into());
        }
        let Some(candidate) = &update.candidate else {
            if current.is_none() {
                return Err(PapError::Conflict.into());
            }
            tx.execute(
                "UPDATE scopes SET phase='DELETING' WHERE scope_id=?1",
                [id.as_str()],
            )?;
            continue;
        };
        asc_pap::validate_scope_assignment(candidate)?;
        if &candidate.scope_id != id
            || candidate.automatic_backend().is_none()
            || candidate.status != ScopeStatus::Active
            || update.expected.as_ref().is_some_and(|old| {
                old.selector != candidate.selector
                    || old.owner_uid != candidate.owner_uid
                    || old.automatic_backend() != candidate.automatic_backend()
            })
        {
            return Err(PapError::Conflict.into());
        }
        check_originals(tx, candidate)?;
        if let Some(row) = current {
            if candidate.automatic_backend() == Some(DeploymentBackend::ActPlane) {
                // Also repair Bindings left behind by earlier versions at startup.
                fence_superseded_file_revisions(tx, candidate)?;
            }
            if row.scope != *candidate {
                let generation = row
                    .generation
                    .and_then(|n| n.checked_add(1))
                    .ok_or(StoreError::Corrupt)?;
                crate::records::replace_scope_assignment(tx, candidate, generation)?;
                if candidate.automatic_backend() == Some(DeploymentBackend::ActPlane) {
                    // Withdrawal of a removed member needs no new process observation.
                    for old in &row.scope.policy_snapshots {
                        if !candidate
                            .policy_snapshots
                            .iter()
                            .any(|p| p.policy_id == old.policy_id)
                        {
                            tx.execute(
                                "UPDATE bindings SET phase='PENDING_DELETE',error_json=NULL,
                                 status_version=status_version+1 WHERE scope_id=?1 AND policy_id=?2
                                 AND phase IN ('PENDING_APPLY','APPLYING','READY','APPLY_FAILED')",
                                params![id.as_str(), old.policy_id.as_str()],
                            )?;
                        }
                    }
                }
            }
        } else {
            insert_scope(tx, candidate)?;
            added = true;
        }
    }
    if added {
        // Check the final membership so the order of source and destination IDs is immaterial.
        let active: usize = tx.query_row(
            "SELECT count(*) FROM scopes WHERE phase='ACTIVE'",
            [],
            |r| r.get(0),
        )?;
        if active > asc_pap::MAX_ACTIVE_SCOPES {
            return Err(
                PapError::InvalidScope(asc_policy_types::ValidationError::new(
                    "scopes",
                    format!(
                        "exceeds the limit of {} active Scopes",
                        asc_pap::MAX_ACTIVE_SCOPES
                    ),
                ))
                .into(),
            );
        }
    }
    Ok(())
}
fn fence_superseded_file_revisions(
    tx: &rusqlite::Transaction<'_>,
    scope: &PreparedScope,
) -> Result<(), RepositoryError> {
    let error = encode(&Failure::new(
        FailureKind::Rejected,
        Failure::FILE_REVISION_SUPERSEDED,
    ))?;
    // Fence old completions while preserving identity for the next process observation.
    let mut fence = tx.prepare_cached(
        "UPDATE bindings SET phase='APPLY_FAILED',error_json=?4,status_version=status_version+1
         WHERE scope_id=?1 AND policy_id=?2 AND json_extract(spec_json,'$.policy.revision')<>?3
         AND phase IN ('PENDING_APPLY','APPLYING','READY','APPLY_FAILED') AND error_json IS NOT ?4",
    )?;
    for member in &scope.policy_snapshots {
        fence.execute(params![
            scope.scope_id.as_str(),
            member.policy_id.as_str(),
            member.revision.get(),
            error
        ])?;
    }
    Ok(())
}

fn check_originals(
    tx: &rusqlite::Transaction<'_>,
    candidate: &PreparedScope,
) -> Result<(), RepositoryError> {
    for projected in &candidate.policy_snapshots {
        if !asc_pap::is_automatic_source(projected) {
            return Err(PapError::Conflict.into());
        }
        let mut original = projected.clone();
        original.deployment = None;
        let head = read_policy(tx, &original.policy_id)?.and_then(|state| state.current);
        if head.as_ref() != Some(&original) {
            return Err(PapError::ReferencedPolicyRevisionNotFound.into());
        }
    }
    Ok(())
}

fn check_sources(
    tx: &rusqlite::Transaction<'_>,
    expected: &[(ResourceId, Revision)],
) -> Result<(), RepositoryError> {
    if automatic_sources(tx)? != expected {
        return Err(PapError::Conflict.into());
    }
    Ok(())
}

fn check_automatic_capacity(
    tx: &rusqlite::Transaction<'_>,
    replacement: Option<(&ResourceId, usize)>,
) -> Result<(), RepositoryError> {
    if excess_automatic_usage(tx, replacement)?.is_some() {
        return Err(PapError::AutomaticPolicyCapacity.into());
    }
    Ok(())
}

// Use the same stored UTF-8 byte count for write admission, planning and migration.
pub(super) fn excess_automatic_usage(
    tx: &rusqlite::Transaction<'_>,
    replacement: Option<(&ResourceId, usize)>,
) -> Result<Option<(usize, usize)>, RepositoryError> {
    let replacing = replacement.map(|(key, _)| key.as_str());
    let (count, bytes, old): (usize, usize, usize) = tx.query_row(
        &format!(
            "SELECT count(*), coalesce(sum(size),0), coalesce(max(CASE WHEN policy_id=?1 THEN size END),0)
             FROM (SELECT policy_id, length(CAST(current_json AS BLOB)) AS size FROM policies
                   WHERE {AUTOMATIC_SOURCE_FILTER})"
        ),
        params![replacing],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    let (count, bytes) = match replacement {
        Some((_, size)) if size < old => return Ok(None),
        Some((_, size)) => (count + usize::from(old == 0), bytes - old + size),
        None => (count, bytes),
    };
    Ok((count > AUTOMATIC_RECORD_LIMIT || bytes > AUTOMATIC_BYTE_LIMIT).then_some((count, bytes)))
}

fn automatic_sources(
    tx: &rusqlite::Transaction<'_>,
) -> Result<Vec<(ResourceId, Revision)>, RepositoryError> {
    let mut stmt = tx.prepare(&format!(
        "SELECT policy_id,last_allocated_revision FROM policies WHERE {AUTOMATIC_SOURCE_FILTER}
         ORDER BY policy_id LIMIT ?1"
    ))?;
    let mut sources = Vec::new();
    for row in stmt.query_map(params![AUTOMATIC_RECORD_LIMIT + 1], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, u32>(1)?))
    })? {
        let (key, revision) = row?;
        sources.push((
            id(key)?,
            Revision::new(revision).map_err(|_| StoreError::Corrupt)?,
        ));
    }
    if sources.len() > AUTOMATIC_RECORD_LIMIT {
        return Err(PapError::AutomaticPolicyCapacity.into());
    }
    Ok(sources)
}

impl SqlitePolicyRepository {
    fn sync_subjects(
        &self,
        key: &ResourceId,
        instances: &[BindingInstance],
        uids: &std::collections::BTreeMap<ProcessIdentity, u32>,
        generation: Option<u64>,
        container: bool,
    ) -> Result<Vec<BindingIntentReceipt>, PapError> {
        self.access(true, |tx| {
            let scope = read_scope(tx, key)?.ok_or(PapError::NotFound)?;
            if scope.scope.status != ScopeStatus::Active {
                return Err(PapError::OperationInProgress.into());
            }
            if scope.generation != generation {
                return Err(PapError::Conflict.into());
            }
            if matches!(
                scope.scope.selector,
                ScopeSelector::KubernetesContainerCgroup { .. }
            ) != container
            {
                return Err(PapError::Conflict.into());
            }
            if let ScopeSelector::Pid { pid } = scope.scope.selector {
                let instances: Vec<_> = instances
                    .iter()
                    .filter_map(BindingInstance::process)
                    .collect();
                if instances.len() > 1 || instances.first().is_some_and(|p| p.pid != pid) {
                    return Err(PapError::Conflict.into());
                }
                if let Some(&instance) = instances.first() {
                    if scope.pin.as_ref().is_some_and(|pin| pin != instance) {
                        return Err(PapError::Conflict.into());
                    }
                    if scope.pin.is_none() {
                        tx.execute(
                            "UPDATE scopes SET pinned_process_json=?2 WHERE scope_id=?1",
                            params![key.as_str(), encode(instance)?],
                        )?;
                        #[cfg(feature = "fault-injection")]
                        fail::fail_point!("policy.sqlite.instances.pinned");
                    }
                }
            }
            let mut changed = Vec::new();
            let mut known = BTreeSet::new();
            for binding_id in binding_ids(tx, key)? {
                let mut binding = read_binding(tx, &binding_id)?.ok_or(StoreError::Corrupt)?;
                known.insert((
                    binding.binding.spec.policy.policy_id.clone(),
                    binding.binding.spec.scope.instance.clone(),
                ));
                let changed_binding =
                    reconcile_existing(&mut binding, &scope.scope, instances, uids)?;
                if changed_binding {
                    save_binding(tx, &binding)?;
                    changed.push(receipt(&binding));
                }
            }
            for instance in instances {
                if scope.scope.automatic_backend().is_some()
                    && scope.scope.owner_uid.is_some_and(|uid| {
                        instance.process().and_then(|p| uids.get(p)) != Some(&uid)
                    })
                {
                    continue;
                }
                for policy in &scope.scope.policy_snapshots {
                    if !known.insert((policy.policy_id.clone(), instance.clone())) {
                        continue;
                    }
                    let snapshot = BindingStateSnapshot {
                        binding: BindingView {
                            spec: PreparedBinding {
                                binding_id: id(uuid::Uuid::new_v4().to_string())?,
                                binding_revision: Revision::new(1)
                                    .map_err(|_| StoreError::Invalid)?,
                                policy: policy.clone(),
                                scope: BindingScope {
                                    scope_id: key.clone(),
                                    selector: scope.scope.selector.clone(),
                                    instance: instance.clone(),
                                },
                            },
                            status: BindingStatus::PendingApply.into(),
                        },
                        status_version: 1,
                        deployments: Vec::new(),
                    };
                    snapshot
                        .binding
                        .validate()
                        .map_err(PapError::InvalidBinding)?;
                    save_binding(tx, &snapshot)?;
                    #[cfg(feature = "fault-injection")]
                    fail::fail_point!("policy.sqlite.instances.binding_inserted");
                    changed.push(receipt(&snapshot));
                }
            }
            Ok(changed)
        })
        .map_err(RepositoryError::pap)
    }
}

// Keep explicit assignment membership while following authorized updates to its Policy head.
fn revise_container_scopes(
    tx: &rusqlite::Transaction<'_>,
    key: &ResourceId,
    policy: Option<&PreparedPolicy>,
) -> Result<(), RepositoryError> {
    let mut query = tx.prepare(
        "SELECT scope_id FROM scopes WHERE phase='ACTIVE'
         AND json_extract(assignment_json,'$.selector.kind')='kubernetes_container_cgroup'",
    )?;
    let ids = query
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    for scope_id in ids {
        let key_scope = id(scope_id)?;
        let mut record = read_scope(tx, &key_scope)?.ok_or(StoreError::Corrupt)?;
        let Some(i) = record
            .scope
            .policy_snapshots
            .iter()
            .position(|p| p.policy_id == *key)
        else {
            continue;
        };
        if let Some(policy) = policy {
            asc_pap::validate_container_policy(policy)?;
            record.scope.policy_snapshots[i] = policy.clone();
        } else {
            record.scope.policy_snapshots.remove(i);
        }
        if record.scope.policy_snapshots.is_empty() {
            tx.execute(
                "UPDATE scopes SET phase='DELETING' WHERE scope_id=?1",
                [key_scope.as_str()],
            )?;
        } else {
            asc_pap::validate_scope_assignment(&record.scope)?;
            let generation = record
                .generation
                .and_then(|n| n.checked_add(1))
                .ok_or(StoreError::Corrupt)?;
            crate::records::replace_scope_assignment(tx, &record.scope, generation)?;
        }
        for binding_id in binding_ids(tx, &key_scope)? {
            let mut b = read_binding(tx, &binding_id)?.ok_or(StoreError::Corrupt)?;
            if b.binding.spec.policy.policy_id != *key {
                continue;
            }
            let known = [b.binding.spec.scope.instance.clone()];
            let changed = if policy.is_some() {
                reconcile_existing(&mut b, &record.scope, &known, &BTreeMap::new())?
            } else {
                retire(&mut b)?
            };
            if changed {
                save_binding(tx, &b)?;
            }
        }
    }
    Ok(())
}

fn reconcile_existing(
    binding: &mut BindingStateSnapshot,
    scope: &PreparedScope,
    instances: &[BindingInstance],
    uids: &std::collections::BTreeMap<ProcessIdentity, u32>,
) -> Result<bool, RepositoryError> {
    let Some(policy) = scope
        .policy_snapshots
        .iter()
        .find(|policy| policy.policy_id == binding.binding.spec.policy.policy_id)
        .filter(|_| instances.contains(&binding.binding.spec.scope.instance))
    else {
        return retire(binding);
    };
    let Some(backend) = scope.automatic_backend().or_else(|| {
        matches!(
            scope.selector,
            ScopeSelector::KubernetesContainerCgroup { .. }
        )
        .then_some(DeploymentBackend::ActPlane)
    }) else {
        return Ok(false);
    };
    if matches!(
        binding.binding.status.phase,
        BindingStatus::PendingDelete
            | BindingStatus::Deleting
            | BindingStatus::DeleteFailed
            | BindingStatus::Deleted
    ) {
        return Ok(false);
    }
    if &binding.binding.spec.policy != policy {
        binding.binding.spec.binding_revision = binding
            .binding
            .spec
            .binding_revision
            .checked_next()
            .map_err(|_| PapError::RevisionExhausted)?;
        binding.binding.spec.policy = policy.clone();
        binding.binding.status.deployments.clear();
    } else if binding.binding.status.phase != BindingStatus::ApplyFailed
        || scope.owner_uid.is_some_and(|uid| {
            binding
                .binding
                .spec
                .scope
                .instance
                .process()
                .and_then(|p| uids.get(p))
                != Some(&uid)
        })
        || !binding
            .binding
            .status
            .error
            .as_ref()
            .is_some_and(|failure| {
                failure.is_recoverable()
                    || (backend == DeploymentBackend::ActPlane
                        && failure.code == "AGENTSIGHT_BINDING_CONFLICT")
            })
    {
        return Ok(false);
    }
    let mut status = binding.binding.status.clone();
    status.phase = BindingStatus::PendingApply;
    status.error = None;
    change_status(binding, status)?;
    Ok(true)
}

fn retire(binding: &mut BindingStateSnapshot) -> Result<bool, RepositoryError> {
    if matches!(
        binding.binding.status.phase,
        BindingStatus::PendingDelete
            | BindingStatus::Deleting
            | BindingStatus::DeleteFailed
            | BindingStatus::Deleted
    ) {
        return Ok(false);
    }
    let mut status = binding.binding.status.clone();
    status.phase = BindingStatus::PendingDelete;
    status.error = None;
    change_status(binding, status)?;
    Ok(true)
}
