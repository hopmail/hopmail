//! Reading what an edge wrote in its `Authentication-Results` (RFC 8601).

/// Whether these results say that DMARC failed for a domain that asks for such mail to be refused or
/// set apart (FIL.5). Results that don't say the policy don't say that.
///
/// The policy is in the property `policy.dmarc` (RFC 9989 section 9.1). Some programs write it in a
/// comment instead: `(p=reject dis=none)`, `(policy=reject)`.
pub(crate) fn forged(results: &str) -> bool {
    clauses(results).iter().any(|clause| {
        let Some((method, result)) = clause.said.split_once('=') else {
            return false;
        };
        let method = method.split('/').next().unwrap_or_default().trim();
        let mut words = result.split_whitespace();
        let failed = words.next().is_some_and(|r| r.eq_ignore_ascii_case("fail"));
        if !failed || !method.eq_ignore_ascii_case("dmarc") {
            return false;
        }
        let property = value(words, &["policy.dmarc"]);
        let comments = || {
            let ends = |c: char| c.is_whitespace() || matches!(c, ',' | ';' | '(' | ')');
            value(clause.comments.split(ends), &["p", "policy"])
        };
        let policy = property.or_else(comments).unwrap_or_default();
        ["reject", "quarantine"]
            .iter()
            .any(|p| policy.eq_ignore_ascii_case(p))
    })
}

/// The value of the first of these words that is `name=value` for one of `names`.
fn value<'a>(words: impl Iterator<Item = &'a str>, names: &[&str]) -> Option<&'a str> {
    words
        .filter_map(|word| word.split_once('='))
        .find(|(name, _)| names.iter().any(|n| n.eq_ignore_ascii_case(name)))
        .map(|(_, value)| value.trim_matches('"'))
}

/// What's said about one method, and the comments on it.
#[derive(Default)]
struct Clause {
    /// Without space around `=`, and with quoted strings left out: none of ours is ever in one, and
    /// they may quote the sender.
    said: String,
    comments: String,
}

fn clauses(results: &str) -> Vec<Clause> {
    let mut all = vec![Clause::default()];
    let (mut depth, mut quoted, mut escaped) = (0_usize, false, false);
    for c in results.chars() {
        let Some(clause) = all.last_mut() else { break };
        if std::mem::take(&mut escaped) {
            continue;
        }
        match c {
            '\\' if quoted || depth > 0 => escaped = true,
            '"' if depth == 0 => {
                quoted = !quoted;
                clause.said.push('"');
            }
            _ if quoted => {}
            '(' => {
                depth += 1;
                clause.comments.push(' ');
                if !clause.said.ends_with('=') {
                    clause.said.push(' ');
                }
            }
            ')' if depth > 0 => depth -= 1,
            c if depth > 0 => clause.comments.push(c),
            ';' => all.push(Clause::default()),
            '=' => {
                clause.said.truncate(clause.said.trim_end().len());
                clause.said.push('=');
            }
            c if c.is_whitespace() && clause.said.ends_with('=') => {}
            c => clause.said.push(c),
        }
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FIL.5.
    #[test]
    fn a_failure_counts_under_a_policy_that_asks_for_it() {
        for results in [
            "dmarc=fail header.from=example.net policy.dmarc=reject",
            "spf=pass smtp.mailfrom=a@b; dmarc=fail (policy not aligned) header.from=x policy.dmarc=quarantine; arc=none",
            "dmarc=fail (p=reject dis=none) header.from=example.net",
            "DMARC/1 = Fail (p=REJECT sp=NONE dis=NONE) header.from=example.net",
            "dkim=none;\tdmarc=fail reason=\"No valid SPF; none\" header.from=x (policy=quarantine)",
            "dmarc=(why)fail policy.dmarc=(said) \treject",
        ] {
            assert!(forged(results), "{results}");
        }
    }

    #[test]
    fn nothing_else_counts() {
        for results in [
            "",
            "none",
            "dmarc=pass policy.dmarc=reject",
            "dmarc=none policy.dmarc=none",
            "dmarc=temperror policy.dmarc=reject",
            "dmarc=fail policy.dmarc=none",
            "dmarc=fail header.from=example.net",
            // What's in force is `none`, whatever the comment adds.
            "dmarc=fail (p=reject) policy.dmarc=none",
            "dmarc=fail (sp=reject p=none)",
            "spf=fail policy.dmarc=reject; dkim=fail (p=reject)",
            // Said by the sender, and quoted.
            "spf=none smtp.helo=\"x; dmarc=fail policy.dmarc=reject\"",
            "spf=none (x; dmarc=fail policy.dmarc=reject)",
            "spf=none smtp.helo=\"\\\"; dmarc=fail policy.dmarc=reject\"",
        ] {
            assert!(!forged(results), "{results}");
        }
    }
}
