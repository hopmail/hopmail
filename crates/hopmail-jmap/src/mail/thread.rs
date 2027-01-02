//! Threads (RFC 8621 section 3).

use std::collections::{BTreeMap, BTreeSet};

use hopmail_model::{Error, Filter, MessageId, Query, ThreadId};
use serde_json::{Map, Value, json};

use super::visible;
use crate::core::{Get, answer, at_most};
use crate::table::Answer;
use crate::{Args, Call};

/// The emails of each thread that JMAP may show, in the order they arrived. None for a thread that
/// isn't there.
pub(crate) async fn emails(
    call: &Call<'_>,
    ids: &[ThreadId],
) -> Result<Vec<Vec<MessageId>>, Error> {
    let mut threads = Vec::with_capacity(ids.len());
    for some in ids.chunks(super::AT_A_TIME) {
        let some = call.session.mail()?.threads(some).await?.into_iter();
        threads.extend(some.map(|thread| thread.map_or_default(|t| t.messages)));
    }
    let all = visible(call.session, &threads.concat()).await?;
    let all: BTreeSet<_> = all.iter().map(|m| m.id).collect();
    for thread in &mut threads {
        thread.retain(|id| all.contains(id));
    }
    Ok(threads)
}

/// Every thread, unless there are more than one call gives.
async fn every(call: &Call<'_>) -> Result<Vec<String>, crate::Failure> {
    let max = call.limits().objects_in_get;
    let mut query = Query::new(Filter::Visible);
    query.collapse_threads = true;
    query.limit = Some(max + 1);
    let first = call.mail()?.query(&query).await?.messages;
    at_most(first.len(), max)?;
    let threads = visible(call.session, &first).await?;
    Ok(threads.iter().map(|m| m.thread.to_string()).collect())
}

pub(crate) async fn get(call: &mut Call<'_>, mut args: Args) -> Answer {
    let mut get = Get::take(call, &mut args)?;
    get.check(&["id", "emailIds"])?;
    args.finish()?;
    let state = call.state().await?;
    let asked = match get.ids.take() {
        Some(ids) => ids,
        None => every(call).await?,
    };
    let known: BTreeMap<&str, ThreadId> = asked
        .iter()
        .filter_map(|id| Some((id.as_str(), call.id(id)?)))
        .collect();
    let ids: Vec<_> = known.values().copied().collect();
    let emails: BTreeMap<_, _> = ids.iter().zip(emails(call, &ids).await?).collect();
    let (mut list, mut not_found) = (Vec::new(), Vec::new());
    for asked in &asked {
        let id = known.get(asked.as_str());
        let found = id.and_then(|id| Some((id, emails.get(id)?)));
        let Some((id, emails)) = found.filter(|(_, emails)| !emails.is_empty()) else {
            not_found.push(asked);
            continue;
        };
        let mut thread = Map::new();
        thread.insert("id".into(), json!(id.to_string()));
        if get.wants("emailIds") {
            let emails: Vec<_> = emails.iter().map(ToString::to_string).collect();
            thread.insert("emailIds".into(), json!(emails));
        }
        list.push(Value::Object(thread));
    }
    answer(json!({
        "accountId": call.account.to_string(),
        "state": state.to_string(),
        "list": list,
        "notFound": not_found,
    }))
}
