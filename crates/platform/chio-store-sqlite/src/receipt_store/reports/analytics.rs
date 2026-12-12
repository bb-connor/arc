// Receipt analytics report query.

use super::*;

use rusqlite::functions::{Aggregate, Context, FunctionFlags};
use rusqlite::types::ValueRef;
use rusqlite::ToSql;

#[path = "analytics/integrity.rs"]
mod integrity;
use super::read_boundary::{ReportReadLimits, ReportSnapshot};

const TOTAL_COST_CHARGED: &str = "chio_total_cost_charged";
const TOTAL_ATTEMPTED_COST: &str = "chio_total_attempted_cost";
const COST_BYTES: usize = 8;
const COST_TOTAL_BYTES: usize = 16;
const COST_TOTAL_UNREPORTABLE: &str =
    "receipt analytics charged-cost total exceeds the reportable range";
const ATTEMPTED_COST_TOTAL_UNREPORTABLE: &str =
    "receipt analytics attempted-cost total exceeds the reportable range";

/// Each dimension visits every matching receipt. Bound the snapshot and scan
/// work until a separately verified rollup is available; filters narrow it.
const MAX_ANALYTICS_RECEIPT_SCAN: i64 = 250_000;
const MAX_ANALYTICS_SQL_STEPS: u64 = 100_000_000;

#[derive(Clone, Copy)]
enum CostMetric {
    Charged,
    Attempted,
}

impl CostMetric {
    fn label(self) -> &'static str {
        match self {
            Self::Charged => "charged-cost",
            Self::Attempted => "attempted-cost",
        }
    }

    fn refusal(self) -> &'static str {
        match self {
            Self::Charged => COST_TOTAL_UNREPORTABLE,
            Self::Attempted => ATTEMPTED_COST_TOTAL_UNREPORTABLE,
        }
    }
}

/// Sum exact eight-byte unsigned projections in u128. SQLite's signed integer
/// and floating-point arithmetic cannot represent the receipt's full domain.
/// NULL contributes zero; malformed storage refuses the report.
struct TotalCost(CostMetric);

impl Aggregate<u128, Vec<u8>> for TotalCost {
    fn init(&self, _context: &mut Context<'_>) -> rusqlite::Result<u128> {
        Ok(0)
    }

    fn step(&self, context: &mut Context<'_>, total: &mut u128) -> rusqlite::Result<()> {
        let amount = match context.get_raw(0) {
            ValueRef::Null => 0,
            ValueRef::Blob(projection) => {
                let bytes: [u8; COST_BYTES] = projection.try_into().map_err(|_| {
                    rusqlite::Error::UserFunctionError(
                        format!(
                            "{} projection is {} bytes, not {COST_BYTES}",
                            self.0.label(),
                            projection.len()
                        )
                        .into(),
                    )
                })?;
                u128::from(u64::from_be_bytes(bytes))
            }
            other => {
                return Err(rusqlite::Error::UserFunctionError(
                    format!(
                        "{} projection is {:?}, not a blob",
                        self.0.label(),
                        other.data_type()
                    )
                    .into(),
                ));
            }
        };
        *total = total
            .checked_add(amount)
            .ok_or_else(|| rusqlite::Error::UserFunctionError(self.0.refusal().into()))?;
        Ok(())
    }

    fn finalize(
        &self,
        _context: &mut Context<'_>,
        total: Option<u128>,
    ) -> rusqlite::Result<Vec<u8>> {
        Ok(total.unwrap_or(0).to_be_bytes().to_vec())
    }
}

/// Refuse totals outside the public u64 metric instead of truncating them.
fn decoded_cost_total(
    row: &rusqlite::Row<'_>,
    index: usize,
    metric: CostMetric,
) -> rusqlite::Result<u64> {
    let total = u128::from_be_bytes(row.get::<_, [u8; COST_TOTAL_BYTES]>(index)?);
    u64::try_from(total).map_err(|_| {
        rusqlite::Error::UserFunctionError(format!("{}: {total}", metric.refusal()).into())
    })
}

fn register_cost_aggregates(connection: &Connection) -> Result<(), ReceiptStoreError> {
    for (name, metric) in [
        (TOTAL_COST_CHARGED, CostMetric::Charged),
        (TOTAL_ATTEMPTED_COST, CostMetric::Attempted),
    ] {
        connection.create_aggregate_function(
            name,
            1,
            FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC,
            TotalCost(metric),
        )?;
    }
    Ok(())
}

/// The metric columns every dimension selects, in the order
/// `ReceiptAnalyticsMetrics::from_raw` consumes them.
fn metric_columns() -> String {
    format!(
        "COUNT(*) AS total_receipts, \
         COALESCE(SUM(CASE WHEN r.decision_kind = 'allow' THEN 1 ELSE 0 END), 0) AS allow_count, \
         COALESCE(SUM(CASE WHEN r.decision_kind = 'deny' THEN 1 ELSE 0 END), 0) AS deny_count, \
         COALESCE(SUM(CASE WHEN r.decision_kind = 'cancelled' THEN 1 ELSE 0 END), 0) \
         AS cancelled_count, \
         COALESCE(SUM(CASE WHEN r.decision_kind = 'incomplete' THEN 1 ELSE 0 END), 0) \
         AS incomplete_count, \
         {TOTAL_COST_CHARGED}(r.cost_charged_be) AS total_cost_charged, \
         {TOTAL_ATTEMPTED_COST}(r.attempted_cost_be) AS total_attempted_cost"
    )
}

fn metrics_from_row(
    row: &rusqlite::Row<'_>,
    first: usize,
) -> rusqlite::Result<ReceiptAnalyticsMetrics> {
    ReceiptAnalyticsMetrics::from_raw(
        nonnegative_count(row, first)?,
        nonnegative_count(row, first + 1)?,
        nonnegative_count(row, first + 2)?,
        nonnegative_count(row, first + 3)?,
        nonnegative_count(row, first + 4)?,
        decoded_cost_total(row, first + 5, CostMetric::Charged)?,
        decoded_cost_total(row, first + 6, CostMetric::Attempted)?,
    )
    .map_err(|error| rusqlite::Error::UserFunctionError(Box::new(error)))
}

/// One read snapshot for every dimension of a report.
///
/// In WAL mode each statement outside a transaction reads its own snapshot, so
/// four statements on one connection can still straddle a concurrent append and
/// return totals that disagree with each other. A deferred transaction pins the
/// snapshot at the first read and rolls back when it drops. It holds back WAL
/// checkpoint truncation while it is open, which the report's own bounds limit.
#[cfg(test)]
fn report_snapshot(
    connection: &Connection,
) -> Result<rusqlite::Transaction<'_>, ReceiptStoreError> {
    Ok(rusqlite::Transaction::new_unchecked(
        connection,
        rusqlite::TransactionBehavior::Deferred,
    )?)
}

/// The filters a report was asked for, owned so the bound parameters can borrow
/// from one place for every dimension.
pub(super) struct AnalyticsScope {
    capability_id: Option<String>,
    tool_server: Option<String>,
    tool_name: Option<String>,
    since: Option<i64>,
    until: Option<i64>,
    agent_subject: Option<String>,
    /// The trusted kernel set this report was read under, used for both the
    /// row filter and the per-row re-verification.
    trusted: chio_kernel::TrustedKernelKeys,
    trusted_kernel_ids: String,
}

/// Whether a dimension resolves each receipt's subject through capability
/// lineage.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SubjectDimension {
    /// The dimension neither filters nor groups by subject.
    Absent,
    /// The dimension groups by the resolved subject and drops receipts whose
    /// subject resolves to nothing.
    Grouped,
}

/// The `FROM` and `WHERE` text for one dimension with the values its positional
/// parameters bind to. Values are bound, never interpolated.
pub(super) struct AnalyticsScan<'bind> {
    pub(super) from_where: String,
    bound: Vec<&'bind dyn ToSql>,
}

impl<'bind> AnalyticsScan<'bind> {
    /// Bind one more value and return the positional index that names it.
    pub(super) fn bind(&mut self, value: &'bind dyn ToSql) -> usize {
        self.bound.push(value);
        self.bound.len()
    }

    pub(super) fn params(&self) -> &[&'bind dyn ToSql] {
        &self.bound
    }
}

impl AnalyticsScope {
    pub(super) fn from_query(
        query: &ReceiptAnalyticsQuery,
        trusted: &chio_kernel::TrustedKernelKeys,
    ) -> Result<Self, ReceiptStoreError> {
        Self::from_filters(
            &query.capability_id,
            &query.tool_server,
            &query.tool_name,
            query.since,
            query.until,
            &query.agent_subject,
            trusted,
        )
    }

    pub(super) fn from_cost_query(
        query: &CostAttributionQuery,
        trusted: &chio_kernel::TrustedKernelKeys,
    ) -> Result<Self, ReceiptStoreError> {
        Self::from_filters(
            &query.capability_id,
            &query.tool_server,
            &query.tool_name,
            query.since,
            query.until,
            &query.agent_subject,
            trusted,
        )
    }

    /// The trusted kernel set every selected row is re-verified under.
    pub(super) fn trusted(&self) -> &chio_kernel::TrustedKernelKeys {
        &self.trusted
    }

    fn from_filters(
        capability_id: &Option<String>,
        tool_server: &Option<String>,
        tool_name: &Option<String>,
        since: Option<u64>,
        until: Option<u64>,
        agent_subject: &Option<String>,
        trusted: &chio_kernel::TrustedKernelKeys,
    ) -> Result<Self, ReceiptStoreError> {
        for value in [capability_id, tool_server, tool_name, agent_subject]
            .into_iter()
            .flatten()
        {
            if crate::integer::count(value.len()) > ReportReadLimits::default().row_bytes {
                return Err(ReceiptStoreError::ReadBoundary(
                    "report filter exceeds its raw byte limit".into(),
                ));
            }
        }
        Ok(Self {
            capability_id: capability_id.clone(),
            tool_server: tool_server.clone(),
            tool_name: tool_name.clone(),
            since: since.map(crate::integer::checked::<_, i64>).transpose()?,
            until: until.map(crate::integer::checked::<_, i64>).transpose()?,
            agent_subject: agent_subject.clone(),
            trusted: trusted.clone(),
            trusted_kernel_ids: trusted.id_json_array(),
        })
    }

    /// Build the scan for one dimension.
    ///
    /// Only the filters the caller supplied become predicates. Under the
    /// `(?N IS NULL OR col = ?N)` form the planner has no usable index on any of
    /// the six indexed columns, so a report was a full table scan whatever it
    /// filtered on.
    pub(super) fn scan(&self, subject: SubjectDimension) -> AnalyticsScan<'_> {
        // Only receipts under a currently trusted kernel key are reported.
        let mut bound: Vec<&dyn ToSql> = vec![&self.trusted_kernel_ids as &dyn ToSql];
        let mut predicates: Vec<String> =
            vec![crate::receipt_store::support::trusted_kernel_key_predicate(
                1,
            )];

        if self.capability_id.is_some() {
            bound.push(&self.capability_id);
            predicates.push(format!("r.capability_id = ?{}", bound.len()));
        }
        if self.tool_server.is_some() {
            bound.push(&self.tool_server);
            predicates.push(format!("r.tool_server = ?{}", bound.len()));
        }
        if self.tool_name.is_some() {
            bound.push(&self.tool_name);
            predicates.push(format!("r.tool_name = ?{}", bound.len()));
        }
        if self.since.is_some() {
            bound.push(&self.since);
            predicates.push(format!("r.timestamp >= ?{}", bound.len()));
        }
        if self.until.is_some() {
            bound.push(&self.until);
            predicates.push(format!("r.timestamp <= ?{}", bound.len()));
        }
        if self.agent_subject.is_some() {
            bound.push(&self.agent_subject);
            let subject_param = bound.len();
            // Written as a disjunction rather than over COALESCE so the subject
            // index stays usable: a receipt carries its own subject whenever its
            // metadata named one, and capability lineage is the fallback for the
            // rest.
            predicates.push(format!(
                "(r.subject_key = ?{subject_param} \
                 OR (r.subject_key IS NULL AND cl.subject_key = ?{subject_param}))"
            ));
        }
        if subject == SubjectDimension::Grouped {
            predicates.push("COALESCE(r.subject_key, cl.subject_key) IS NOT NULL".to_string());
        }

        // `capability_lineage.capability_id` is that table's primary key, so the
        // left join can neither add nor drop a receipt row, and it is left out
        // where no predicate or grouping reads the lineage subject.
        let resolves_subject = self.agent_subject.is_some() || subject == SubjectDimension::Grouped;
        let mut from_where = String::from("FROM chio_tool_receipts r");
        if resolves_subject {
            from_where.push_str(
                "\n            LEFT JOIN capability_lineage cl \
                 ON r.subject_key IS NULL AND r.capability_id = cl.capability_id",
            );
        }
        from_where.push_str("\n            WHERE ");
        from_where.push_str(&predicates.join("\n              AND "));

        AnalyticsScan { from_where, bound }
    }
}

pub(super) fn selected_query<'bind>(
    scope: &'bind AnalyticsScope,
    row_bytes: &'bind i64,
    row_ceiling: &'bind i64,
    financial_only: bool,
) -> (String, AnalyticsScan<'bind>) {
    let mut scan = scope.scan(SubjectDimension::Absent);
    if financial_only {
        // Financial selection is a stored projection, not authenticated exclusion.
        // Avoid parsing unbounded raw JSON inside the SQL predicate.
        scan.from_where.push_str(&format!("\n AND (r.cost_currency IS NOT NULL OR r.cost_charged_be IS NOT NULL OR r.attempted_cost_be IS NOT NULL)"));
    }
    let byte_index = scan.bind(row_bytes);
    let ceiling_index = scan.bind(row_ceiling);
    let sql = format!(
        "SELECT {} {} ORDER BY r.seq ASC LIMIT ?{ceiling_index}",
        super::read_boundary::receipt_columns(byte_index),
        scan.from_where
    );
    (sql, scan)
}

fn receipt_ceiling_query<'bind>(
    scope: &'bind AnalyticsScope,
    ceiling: &'bind i64,
) -> (String, AnalyticsScan<'bind>) {
    let mut scan = scope.scan(SubjectDimension::Absent);
    let limit = scan.bind(ceiling);
    // The subquery's LIMIT stops the walk one row past the ceiling, so the check
    // costs a bounded scan rather than a count of the whole match.
    let sql = format!(
        "SELECT COUNT(*) FROM (SELECT 1 {} LIMIT ?{limit})",
        scan.from_where
    );
    (sql, scan)
}

fn summary_query(scope: &AnalyticsScope) -> (String, AnalyticsScan<'_>) {
    let scan = scope.scan(SubjectDimension::Absent);
    let sql = format!("SELECT {} {}", metric_columns(), scan.from_where);
    (sql, scan)
}

fn agent_query<'bind>(
    scope: &'bind AnalyticsScope,
    group_limit: &'bind i64,
) -> (String, AnalyticsScan<'bind>) {
    let mut scan = scope.scan(SubjectDimension::Grouped);
    let limit = scan.bind(group_limit);
    let sql = format!(
        "SELECT COALESCE(r.subject_key, cl.subject_key) AS subject_key, {} {}
            GROUP BY COALESCE(r.subject_key, cl.subject_key)
            ORDER BY total_receipts DESC, subject_key ASC
            LIMIT ?{limit}",
        metric_columns(),
        scan.from_where
    );
    (sql, scan)
}

fn tool_query<'bind>(
    scope: &'bind AnalyticsScope,
    group_limit: &'bind i64,
) -> (String, AnalyticsScan<'bind>) {
    let mut scan = scope.scan(SubjectDimension::Absent);
    let limit = scan.bind(group_limit);
    let sql = format!(
        "SELECT r.tool_server, r.tool_name, {} {}
            GROUP BY r.tool_server, r.tool_name
            ORDER BY total_receipts DESC, r.tool_server ASC, r.tool_name ASC
            LIMIT ?{limit}",
        metric_columns(),
        scan.from_where
    );
    (sql, scan)
}

fn time_query<'bind>(
    scope: &'bind AnalyticsScope,
    bucket_width: &'bind i64,
    group_limit: &'bind i64,
) -> (String, AnalyticsScan<'bind>) {
    let mut scan = scope.scan(SubjectDimension::Absent);
    let width = scan.bind(bucket_width);
    let limit = scan.bind(group_limit);
    let sql = format!(
        "SELECT CAST((r.timestamp / ?{width}) * ?{width} AS INTEGER) AS bucket_start, {} {}
            GROUP BY bucket_start
            ORDER BY bucket_start ASC
            LIMIT ?{limit}",
        metric_columns(),
        scan.from_where
    );
    (sql, scan)
}

impl SqliteReceiptStore {
    /// Receipt activity and financial totals over the receipts a report's
    /// filters select.
    ///
    /// `total_cost_charged` is decoded from the typed `cost_charged_be`
    /// projection, which holds the eight big-endian bytes of the `u64` the
    /// receipt's financial metadata carried. A receipt with no financial block
    /// leaves that projection NULL: it contributes nothing to the total and
    /// still counts toward `total_receipts`. A projection of any other width
    /// violates the column's `CHECK` constraint and refuses the report. Charges
    /// totalling beyond `u64` refuse for the same reason rather than reporting a
    /// truncated figure.
    ///
    /// The projection holds minor units and the currency lives in a sibling
    /// column this report neither filters on nor returns, so a corpus spanning
    /// more than one currency totals unlike units. Read the total as money only
    /// where one currency is in use.
    ///
    /// Charged and attempted costs use exact unsigned projections. Before
    /// aggregation, every selected identity/filter/group projection must match
    /// the verified signed receipt and its validated local lineage fallback in
    /// the same read snapshot. A reportable total must fit in `u64`.
    ///
    /// Only receipts whose kernel key is in `trusted` are selected, and every
    /// selected receipt is re-verified under its enrolled key in the same read
    /// snapshot. A selected row that fails refuses the report. Stored selectors
    /// can still exclude rows before verification; no exclusion completeness or
    /// history guarantee is supplied.
    ///
    /// A report matching more receipts than `MAX_ANALYTICS_RECEIPT_SCAN` is
    /// refused. `since` and `until` bound it.
    pub fn query_receipt_analytics(
        &self,
        query: &ReceiptAnalyticsQuery,
        trusted: &chio_kernel::TrustedKernelKeys,
    ) -> Result<ReceiptAnalyticsResponse, ReceiptStoreError> {
        self.receipt_analytics_within(query, trusted, MAX_ANALYTICS_RECEIPT_SCAN)
    }

    fn receipt_analytics_within(
        &self,
        query: &ReceiptAnalyticsQuery,
        trusted: &chio_kernel::TrustedKernelKeys,
        receipt_ceiling: i64,
    ) -> Result<ReceiptAnalyticsResponse, ReceiptStoreError> {
        self.receipt_analytics_with_limits(query, trusted, receipt_ceiling, MAX_ANALYTICS_SQL_STEPS)
    }

    fn receipt_analytics_with_limits(
        &self,
        query: &ReceiptAnalyticsQuery,
        trusted: &chio_kernel::TrustedKernelKeys,
        receipt_ceiling: i64,
        sql_steps: u64,
    ) -> Result<ReceiptAnalyticsResponse, ReceiptStoreError> {
        let limits = ReportReadLimits {
            rows: u64::try_from(receipt_ceiling).map_err(|_| {
                ReceiptStoreError::ReadBoundary("invalid analytics row limit".into())
            })?,
            sql_steps,
            ..ReportReadLimits::default()
        };
        self.receipt_analytics_with_read_limits(query, trusted, limits, || Ok(()))
    }

    fn receipt_analytics_with_read_limits(
        &self,
        query: &ReceiptAnalyticsQuery,
        trusted: &chio_kernel::TrustedKernelKeys,
        limits: ReportReadLimits,
        after_snapshot: impl FnOnce() -> Result<(), ReceiptStoreError>,
    ) -> Result<ReceiptAnalyticsResponse, ReceiptStoreError> {
        require_admin_receipt_read_context(
            query.read_context.as_ref(),
            "receipt analytics report",
        )?;
        let group_limit = crate::integer::checked::<_, i64>(
            query
                .group_limit
                .unwrap_or(50)
                .clamp(1, MAX_ANALYTICS_GROUP_LIMIT),
        )?;
        let time_bucket = query.time_bucket.unwrap_or(AnalyticsTimeBucket::Day);
        let bucket_width = crate::integer::checked::<_, i64>(time_bucket.width_secs())?;
        let scope = AnalyticsScope::from_query(query, trusted)?;

        let connection = self.connection()?;
        register_cost_aggregates(&connection)?;
        let receipt_ceiling = sqlite_i64(limits.rows, "analytics receipt ceiling")?;
        let mut owner = ReportSnapshot::new(&connection, "receipt analytics report", limits)?;
        after_snapshot()?;
        let (snapshot, budget) = owner.split();
        let result = (|| {
            let ceiling = receipt_ceiling.saturating_add(1);
            let (ceiling_sql, ceiling_scan) = receipt_ceiling_query(&scope, &ceiling);
            let matched: i64 =
                snapshot.query_row(&ceiling_sql, ceiling_scan.params(), |row| row.get(0))?;
            if matched > receipt_ceiling {
                return Err(ReceiptStoreError::ReadBoundary(format!(
                    "receipt analytics report covers more than {receipt_ceiling} receipts; \
                 bound it with `since` and `until`"
                )));
            }

            integrity::verify_report_costs(snapshot, &scope, budget)?;

            let (summary_sql, summary_scan) = summary_query(&scope);
            let summary = snapshot.query_row(&summary_sql, summary_scan.params(), |row| {
                metrics_from_row(row, 0)
            })?;

            let group_ceiling = sqlite_i64(
                budget.limits.groups.checked_add(1).ok_or_else(|| {
                    ReceiptStoreError::ReadBoundary("invalid report group limit".into())
                })?,
                "report group limit",
            )?;
            for (group_sql, group_scan) in [
                agent_query(&scope, &group_ceiling),
                tool_query(&scope, &group_ceiling),
                time_query(&scope, &bucket_width, &group_ceiling),
            ] {
                let count: i64 = snapshot.query_row(
                    &format!("SELECT COUNT(*) FROM ({group_sql})"),
                    group_scan.params(),
                    |row| row.get(0),
                )?;
                budget.groups(usize::try_from(count).map_err(|_| {
                    ReceiptStoreError::Conflict("invalid report group count".into())
                })?)?;
            }

            let (agent_sql, agent_scan) = agent_query(&scope, &group_limit);
            let by_agent = snapshot
                .prepare(&agent_sql)?
                .query_map(agent_scan.params(), |row| {
                    Ok(AgentAnalyticsRow {
                        subject_key: row.get(0)?,
                        metrics: metrics_from_row(row, 1)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;

            let (tool_sql, tool_scan) = tool_query(&scope, &group_limit);
            let by_tool = snapshot
                .prepare(&tool_sql)?
                .query_map(tool_scan.params(), |row| {
                    Ok(ToolAnalyticsRow {
                        tool_server: row.get(0)?,
                        tool_name: row.get(1)?,
                        metrics: metrics_from_row(row, 2)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;

            let (time_sql, time_scan) = time_query(&scope, &bucket_width, &group_limit);
            let by_time = snapshot
                .prepare(&time_sql)?
                .query_map(time_scan.params(), |row| {
                    let bucket_start =
                        u64::try_from(row.get::<_, i64>(0)?.max(0)).unwrap_or_default();
                    Ok(TimeAnalyticsRow {
                        bucket_start,
                        bucket_end: bucket_start
                            .saturating_add(u64::try_from(bucket_width.max(1)).unwrap_or_default())
                            .saturating_sub(1),
                        metrics: metrics_from_row(row, 1)?,
                    })
                })?
                .collect::<Result<Vec<_>, _>>()?;

            Ok(ReceiptAnalyticsResponse {
                summary,
                by_agent,
                by_tool,
                by_time,
            })
        })();
        owner.finish(result)
    }
}

#[cfg(test)]
#[path = "analytics_tests.rs"]
mod analytics_tests;

fn nonnegative_count(row: &rusqlite::Row<'_>, index: usize) -> rusqlite::Result<u64> {
    let value = row.get::<_, i64>(index)?;
    u64::try_from(value).map_err(|_| rusqlite::Error::IntegralValueOutOfRange(index, value))
}
