//! Micro-averages over supplied judgments only. No grading or inference.
use super::{Case, Result};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Label {
    expected: bool,
    predicted: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Context {
    relevant: u64,
    selected: u64,
    hits: u64,
}

#[derive(Default, Debug, Serialize)]
pub struct Labels {
    pub tp: u64,
    pub fp: u64,
    #[serde(rename = "fn")]
    pub missed: u64,
    pub tn: u64,
    pub precision: Option<f64>,
    pub recall: Option<f64>,
    pub f1: Option<f64>,
    pub false_positive_rate: Option<f64>,
}

#[derive(Default, Debug, Serialize)]
pub struct Metrics {
    pub completion_rate: f64,
    pub labels: Labels,
    pub context_cases: u64,
    pub retrieval_recall: Option<f64>,
    pub context_relevance: Option<f64>,
    pub cost_cases: u64,
    pub total_microusd: Option<u64>,
    pub mean_microusd_per_measured_task: Option<f64>,
    pub mean_tokens_per_measured_task: Option<f64>,
}

fn ratio(n: u64, d: u64) -> Option<f64> {
    (d != 0).then(|| n as f64 / d as f64)
}

fn accumulate(sum: &mut u64, n: u64) -> Result<()> {
    *sum = sum.checked_add(n).ok_or("metric total overflow")?;
    Ok(())
}

pub(super) fn measure(cases: &[Case], planned: usize, completed: usize) -> Result<Metrics> {
    let mut m = Metrics {
        completion_rate: completed as f64 / planned as f64,
        ..Metrics::default()
    };
    let mut totals = Context { relevant: 0, selected: 0, hits: 0 };
    let (mut tokens, mut pairs) = (0, 0);
    let l = &mut m.labels;
    for c in cases {
        if let Some(label) = &c.label {
            match (label.expected, label.predicted) {
                (true, true) => l.tp += 1,
                (false, true) => l.fp += 1,
                (true, false) => l.missed += 1,
                (false, false) => l.tn += 1,
            }
        }
        if let Some(ctx) = &c.context {
            if ctx.hits > ctx.relevant.min(ctx.selected) {
                return Err("context hits exceed the available items");
            }
            accumulate(&mut totals.hits, ctx.hits)?;
            accumulate(&mut totals.relevant, ctx.relevant)?;
            accumulate(&mut totals.selected, ctx.selected)?;
            m.context_cases += 1;
        }
        if let Some(cost) = c.cost_microusd {
            accumulate(m.total_microusd.get_or_insert(0), cost)?;
            m.cost_cases += 1;
        }
        if let (Some(input), Some(output)) = (c.input_tokens, c.output_tokens) {
            accumulate(&mut tokens, input)?;
            accumulate(&mut tokens, output)?;
            pairs += 1;
        }
    }
    // Label counts are bounded by the number of records in a 4 MiB file.
    l.precision = ratio(l.tp, l.tp + l.fp);
    l.recall = ratio(l.tp, l.tp + l.missed);
    l.f1 = ratio(2 * l.tp, 2 * l.tp + l.fp + l.missed);
    l.false_positive_rate = ratio(l.fp, l.fp + l.tn);
    m.retrieval_recall = ratio(totals.hits, totals.relevant);
    m.context_relevance = ratio(totals.hits, totals.selected);
    m.mean_microusd_per_measured_task = m.total_microusd.and_then(|n| ratio(n, m.cost_cases));
    m.mean_tokens_per_measured_task = ratio(tokens, pairs);
    Ok(m)
}
