use std::collections::{BTreeMap, BTreeSet};

use std::sync::Arc;

use chio_core_types::crypto::{canonical_json_bytes, AuthorityRole, PublicKey, RoleSigner, Signer};
use chio_kernel::ToolInvocationContext;

use super::*;
use crate::{ChildSubmission, ChildWork, WorkerWait};

impl Store {
    pub fn with_process_signer<T>(
        &self,
        id: &str,
        sign: impl FnOnce(&CapabilityToken, &RoleSigner) -> T,
    ) -> Result<T, ProcessError> {
        self.require_running(id)?;
        let process =
            read_process(&self.connection, id)?.ok_or_else(|| ProcessError::NotFound(id.into()))?;
        let signer = process_signer(&self.connection, &self.signers, &process)?;
        Ok(sign(&process.capability, signer))
    }

    /// Bind each named process to its Subject signer. The journal records
    /// the key id only; the signer stays in this run's memory. An existing
    /// binding cannot change.
    pub fn provision_signers(
        &mut self,
        keys: &[(String, Arc<RoleSigner>)],
    ) -> Result<(), ProcessError> {
        for (_, signer) in keys {
            self.signers.insert_process(Arc::clone(signer))?;
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        for (id, signer) in keys {
            let process =
                read_process(&tx, id)?.ok_or_else(|| ProcessError::NotFound(id.clone()))?;
            let key_id = signer.public_key()?.id();
            if key_id != process.capability.subject {
                return Err(ProcessError::Conflict);
            }
            tx.execute(
                "INSERT OR IGNORE INTO process_delegation_keys VALUES(?1,?2)",
                params![id, key_id.to_hex()],
            )?;
            let stored: Option<String> = tx
                .query_row(
                    "SELECT key_id FROM process_delegation_keys WHERE process_id=?1",
                    [id],
                    |r| r.get(0),
                )
                .optional()?;
            if stored.as_deref() != Some(key_id.to_hex().as_str()) {
                return Err(ProcessError::Conflict);
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Name the bounded pool of Subject signers a spawn template's dynamic
    /// children consume, one identity per child for life.
    pub fn add_spawn_pool(
        &mut self,
        template: &str,
        signers: Vec<Arc<RoleSigner>>,
    ) -> Result<(), ProcessError> {
        self.signers.add_pool(template, signers)
    }

    pub fn caller(&self, context: &ToolInvocationContext) -> Result<ProcessSnapshot, ProcessError> {
        caller(&self.connection, context, self.clock.as_ref())
    }

    pub fn submit_child(
        &mut self,
        submission: ChildSubmission<'_>,
        issue: impl FnOnce(
            &CapabilityToken,
            &RoleSigner,
            &PublicKey,
        ) -> Result<CapabilityToken, ProcessError>,
    ) -> Result<ChildWork, ProcessError> {
        crate::validate_id(submission.template)?;
        let capability_keys = submission.capability_keys.ok_or(ProcessError::Invalid(
            "dynamic child verification requires Capability keys",
        ))?;
        if canonical_json_bytes(submission.input)?.len() > 65_536
            || submission.budget_share_bps == 0
            || submission.budget_share_bps > 10_000
        {
            return Err(ProcessError::Invalid(
                "child input or budget share exceeds bounds",
            ));
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let parent = caller(&tx, submission.context, self.clock.as_ref())?;
        let hash = digest(&(
            &parent.id,
            submission.context.server_id(),
            submission.context.tool_name(),
            submission.template,
            submission.input,
            submission.budget_share_bps,
        ))?;
        let existing: Option<(String, String)> = tx
            .query_row(
                "SELECT request_hash,process_id FROM process_child_work WHERE request_id=?1",
                [submission.context.request_id()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((stored, id)) = existing {
            if stored != hash {
                return Err(ProcessError::Conflict);
            }
            return work(&tx, &id);
        }
        let sequence: u32 = tx.query_row(
            "SELECT COALESCE(MAX(sequence),0)+1 FROM process_child_work",
            [],
            |r| r.get(0),
        )?;
        if sequence > submission.max_submissions.min(128) {
            return Err(ProcessError::Limit("dynamic submissions"));
        }
        let id = format!("dyn_{sequence}");
        if read_process(&tx, &id)?.is_some() {
            return Err(ProcessError::Conflict);
        }
        let signer = process_signer(&tx, &self.signers, &parent)?;
        // Take the template's first identity no earlier child consumed. The
        // durable record is written before signing; a consumed identity is
        // never offered again, here or after a restart.
        let mut unconsumed = None;
        for key_id in self.signers.pool(submission.template) {
            let used: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM process_spawn_pool_used WHERE key_id=?1)",
                [key_id.to_hex()],
                |r| r.get(0),
            )?;
            if !used {
                unconsumed = Some(*key_id);
                break;
            }
        }
        let subject_id = unconsumed
            .ok_or_else(|| ProcessError::PoolExhausted(submission.template.to_owned()))?;
        tx.execute(
            "INSERT INTO process_spawn_pool_used VALUES(?1,?2,?3)",
            params![
                subject_id.to_hex(),
                submission.template,
                submission.context.request_id()
            ],
        )?;
        let subject = self.signers.signer(&id, &subject_id)?.public_key()?;
        if subject.id() != subject_id {
            return Err(ProcessError::Conflict);
        }
        let capability = issue(&parent.capability, signer, &subject)?;
        // The issuer signature resolves under Capability and every delegation
        // link verifies, before any row is written.
        chio_kernel_core::verify_capability(&capability, capability_keys, self.clock.as_ref())
            .map_err(|_| ProcessError::Invalid("dynamic child capability failed verification"))?;
        if capability.subject != subject_id
            || capability.budget_share_bps != Some(submission.budget_share_bps)
        {
            return Err(ProcessError::Conflict);
        }
        attach_child(&tx, &parent.id, &id, &capability, crate::validate_child)?;
        tx.execute(
            "INSERT INTO process_delegation_keys VALUES(?1,?2)",
            params![id, subject_id.to_hex()],
        )?;
        tx.execute(
            "INSERT INTO process_child_work VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![
                sequence,
                submission.context.request_id(),
                hash,
                id,
                parent.id,
                submission.template,
                serde_json::to_string(submission.input)?
            ],
        )?;
        let result = work(&tx, &id)?;
        tx.commit()?;
        Ok(result)
    }

    pub fn child_work(&self) -> Result<Vec<ChildWork>, ProcessError> {
        let mut statement = self
            .connection
            .prepare("SELECT process_id FROM process_child_work ORDER BY sequence")?;
        let ids = statement
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        ids.iter().map(|id| work(&self.connection, id)).collect()
    }

    pub fn worker_waits(&self) -> Result<BTreeMap<String, Vec<String>>, ProcessError> {
        waits(&self.connection)
    }

    pub fn worker_wait(&self, process_id: &str) -> Result<Option<WorkerWait>, ProcessError> {
        let (children, settled): (Option<String>, bool) = self
            .connection
            .query_row(
                "SELECT w.children,s.process_id IS NOT NULL FROM processes p
             LEFT JOIN process_worker_waits w ON w.process_id=p.id
             LEFT JOIN process_settled_waits s ON s.process_id=p.id WHERE p.id=?1",
                [process_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
            .ok_or_else(|| ProcessError::NotFound(process_id.to_owned()))?;
        match children {
            Some(children) => Ok(Some(WorkerWait {
                children: serde_json::from_str(&children)?,
                settled,
            })),
            None if settled => Err(ProcessError::Invalid(
                "settled wait has no child dependency record",
            )),
            None => Ok(None),
        }
    }

    pub fn wait_for_children(
        &mut self,
        context: &ToolInvocationContext,
        children: &[String],
        validate: impl FnOnce(&str, &BTreeMap<String, Vec<String>>) -> Result<(), ProcessError>,
    ) -> Result<String, ProcessError> {
        self.record_wait(context, children, false, validate)
    }

    pub fn wait_for_settled_children(
        &mut self,
        context: &ToolInvocationContext,
        children: &[String],
        validate: impl FnOnce(&str, &BTreeMap<String, Vec<String>>) -> Result<(), ProcessError>,
    ) -> Result<String, ProcessError> {
        self.record_wait(context, children, true, validate)
    }

    fn record_wait(
        &mut self,
        context: &ToolInvocationContext,
        children: &[String],
        settled: bool,
        validate: impl FnOnce(&str, &BTreeMap<String, Vec<String>>) -> Result<(), ProcessError>,
    ) -> Result<String, ProcessError> {
        if children.is_empty()
            || children.len() > 128
            || children.iter().collect::<BTreeSet<_>>().len() != children.len()
        {
            return Err(ProcessError::Invalid(
                "wait requires 1-128 unique direct children",
            ));
        }
        let tx = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let parent = caller(&tx, context, self.clock.as_ref())?;
        for id in children {
            let child = read_process(&tx, id)?.ok_or_else(|| ProcessError::NotFound(id.clone()))?;
            require_running(&child)?;
            if child.parent_id.as_deref() != Some(parent.id.as_str()) {
                return Err(ProcessError::Invalid("wait target is not a direct child"));
            }
        }
        let mut proposed = waits(&tx)?;
        proposed.insert(parent.id.clone(), children.to_vec());
        validate(&parent.id, &proposed)?;
        tx.execute("INSERT INTO process_worker_waits VALUES(?1,?2) ON CONFLICT(process_id) DO UPDATE SET children=excluded.children",
            params![parent.id, serde_json::to_string(children)?])?;
        if settled {
            tx.execute(
                "INSERT OR IGNORE INTO process_settled_waits VALUES(?1)",
                [&parent.id],
            )?;
        } else {
            tx.execute(
                "DELETE FROM process_settled_waits WHERE process_id=?1",
                [&parent.id],
            )?;
        }
        tx.commit()?;
        Ok(parent.id)
    }
}

/// The installed Subject signer for a process whose journal binding names
/// the same key id as its capability subject.
pub(super) fn process_signer<'s>(
    db: &Connection,
    signers: &'s crate::signers::ProcessSigners,
    process: &ProcessSnapshot,
) -> Result<&'s RoleSigner, ProcessError> {
    let stored: Option<String> = db
        .query_row(
            "SELECT key_id FROM process_delegation_keys WHERE process_id=?1",
            [&process.id],
            |r| r.get(0),
        )
        .optional()?;
    let stored = stored.ok_or(ProcessError::Invalid(
        "process has no provisioned delegation identity",
    ))?;
    if stored != process.capability.subject.to_hex() {
        return Err(ProcessError::Conflict);
    }
    let signer = signers.signer(&process.id, &process.capability.subject)?;
    if signer.role() != AuthorityRole::Subject
        || signer.public_key()?.id() != process.capability.subject
    {
        return Err(ProcessError::Conflict);
    }
    Ok(signer)
}

fn caller(
    db: &Connection,
    context: &ToolInvocationContext,
    clock: &dyn Clock,
) -> Result<ProcessSnapshot, ProcessError> {
    let mut statement =
        db.prepare("SELECT id FROM processes WHERE json_extract(capability,'$.id')=?1")?;
    let ids = statement
        .query_map([context.capability_id()], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    let mut matched = None;
    for id in ids {
        let process = read_process(db, &id)?.ok_or(ProcessError::Conflict)?;
        if process.capability.subject.to_hex() == context.subject_key()
            && digest(&process.capability)? == context.capability_hash()
        {
            if matched.is_some() {
                return Err(ProcessError::Conflict);
            }
            matched = Some(process);
        }
    }
    let process = matched.ok_or(ProcessError::Unauthenticated)?;
    require_running(&process)?;
    // Sample the kernel's fenced authority clock after taking the store lock
    // and locating the caller. Independently opened registries share this fence.
    let now = clock
        .unix_millis()
        .map_err(chio_kernel::KernelError::from)?
        .as_secs();
    if now < process.capability.issued_at || now >= process.capability.expires_at {
        return Err(ProcessError::Unauthenticated);
    }
    Ok(process)
}

fn work(db: &Connection, id: &str) -> Result<ChildWork, ProcessError> {
    let (parent, template, input): (String, String, String) = db.query_row(
        "SELECT parent_id,template,input FROM process_child_work WHERE process_id=?1",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    Ok(ChildWork {
        process: id.to_owned(),
        parent,
        template,
        input: serde_json::from_str(&input)?,
    })
}

fn waits(db: &Connection) -> Result<BTreeMap<String, Vec<String>>, ProcessError> {
    let mut statement =
        db.prepare("SELECT process_id,children FROM process_worker_waits ORDER BY process_id")?;
    let mut result = BTreeMap::new();
    for row in statement.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
        let (id, children) = row?;
        result.insert(id, serde_json::from_str(&children)?);
    }
    Ok(result)
}
