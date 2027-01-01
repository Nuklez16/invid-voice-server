//! Shape of a clean schema-11 Store created by the 1.0.0 bridge, and of the
//! tables later steps add. Additional operator tables are outside the
//! application contract.
use rusqlite::Transaction;
use std::collections::BTreeMap;

type Column = (String, String, i64, i64);

/// A schema number and SQLite integrity check alone cannot detect a dropped
/// archive table or renamed permission column. Use the same snapshot for all
/// checks, without reading any message contents or attempting repairs.
pub(crate) fn check(tx: &Transaction<'_>, version: i64) -> Result<(), Box<dyn std::error::Error>> {
    let mut tables: BTreeMap<String, Vec<Column>> =
        serde_json::from_str(include_str!("schema-11.json"))?;
    for (step, shape) in [
        (12, include_str!("schema-12.json")),
        (14, include_str!("schema-14.json")),
        (15, include_str!("schema-15.json")),
        (16, include_str!("schema-16.json")),
        (17, include_str!("schema-17.json")),
        (18, include_str!("schema-18.json")),
        (19, include_str!("schema-19.json")),
    ] {
        if version >= step {
            let added: BTreeMap<String, Vec<Column>> = serde_json::from_str(shape)?;
            tables.extend(added);
        }
    }
    let mut table = tx.prepare(
        "SELECT ncol FROM pragma_table_list WHERE schema='main' AND name=?1
         AND type='table' AND strict=1 AND wr=0",
    )?;
    let mut columns = tx.prepare(
        "SELECT name, type, [notnull], pk FROM pragma_table_xinfo(?1, 'main')
         WHERE hidden=0 ORDER BY cid",
    )?;
    for (name, expected) in tables {
        let count: i64 = table.query_row([&name], |r| r.get(0))?;
        if count != i64::try_from(expected.len())? {
            return Err("unexpected bridge column count".into());
        }
        let mut rows = columns.query([&name])?;
        for column in expected {
            let row = rows.next()?.ok_or("missing bridge column")?;
            if (row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?) != column {
                return Err("unexpected bridge column definition".into());
            }
        }
    }
    Ok(())
}
