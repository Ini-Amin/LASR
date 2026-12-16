//! Standalone HTML generated from aggregate numbers only.
use lasr_review::Summary;

fn percent(value: Option<f64>) -> String {
    value.map_or_else(|| "—".into(), |v| format!("{:.2}%", v * 100.0))
}

fn amount(value: Option<f64>) -> String {
    value.map_or_else(|| "—".into(), |v| format!("{v:.2}"))
}

pub fn render(s: &Summary) -> String {
    let m = &s.metrics;
    let l = &m.labels;
    let mut page = String::from(r#"<!doctype html>
<html lang="en"><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>LASR / Defensive review</title>
<style>
*{box-sizing:border-box}body{background:#f6f6f2;color:#141617;margin:auto;max-width:1060px;padding:4vw;font:16px/1.45 system-ui,sans-serif;font-variant-numeric:tabular-nums}
header,footer,section,dl div{display:flex;justify-content:space-between;align-items:baseline;gap:1em}
header,footer{border-top:3px solid;padding-top:.6rem;font:600 .85rem monospace}header span{color:#a52f0a}
h1{font-size:clamp(2.8rem,8vw,6rem);line-height:1;letter-spacing:-.065em;margin:.6em 0}
section{border-top:2px solid;padding:1rem 0 2rem}h2{margin:0;font-size:1.2rem;letter-spacing:-.03em}
dl{width:64%;margin:0}dl div{padding:.45rem 0;border-bottom:1px solid #babdbd}dd{margin:0;font-weight:650}
strong{font-size:clamp(2rem,5vw,4rem);letter-spacing:-.06em}p{margin:.5rem 0 1.5rem}
meter{width:100%;height:1.3rem;accent-color:#b5340c}
@media(max-width:650px){section{display:block}dl{width:100%;margin-top:.5rem}header,footer{flex-wrap:wrap}}
</style><body><header>LASR / REVIEW <span>OFFLINE · PRE-GRADED</span></header><main>
<h1>Defensive results</h1>"#);
    page.push_str(&format!(
        "<strong>{} complete</strong><meter aria-label='Completion' value='{}' max='1'></meter>
        <p>{} of {} planned tasks reached a pass or fail verdict.</p>",
        percent(Some(m.completion_rate)), m.completion_rate, s.passed + s.failed, s.planned
    ));
    let mut group = |title: &str, rows: &[(&str, String)]| {
        page.push_str(&format!("<section><h2>{title}</h2><dl>"));
        for (name, value) in rows {
            page.push_str(&format!("<div><dt>{name}</dt><dd>{value}</dd></div>"));
        }
        page.push_str("</dl></section>");
    };
    group("01 / Coverage", &[
        ("Passed / failed", format!("{} / {}", s.passed, s.failed)),
        ("Errors / missing", format!("{} / {}", s.errors, s.missing)),
        ("Pass rate, all planned", percent(Some(s.pass_rate_all))),
        ("Pass rate, reported", percent(s.pass_rate_reported)),
    ]);
    group("02 / Classification", &[
        ("True positives / negatives", format!("{} / {}", l.tp, l.tn)),
        ("False positives / negatives", format!("{} / {}", l.fp, l.missed)),
        ("Precision", percent(l.precision)),
        ("Recall", percent(l.recall)),
        ("F1", percent(l.f1)),
        ("False positive rate", percent(l.false_positive_rate)),
    ]);
    group("03 / Context", &[
        ("Cases with judgments", m.context_cases.to_string()),
        ("Retrieval recall", percent(m.retrieval_recall)),
        ("Context relevance", percent(m.context_relevance)),
    ]);
    group("04 / Usage", &[
        ("Cases with both token counts", s.token_reported_cases.to_string()),
        ("Mean tokens per measured task", amount(m.mean_tokens_per_measured_task)),
        ("Cases with cost", m.cost_cases.to_string()),
        ("Total reported cost (µUSD)", m.total_microusd.map_or("—".into(), |n| n.to_string())),
        ("Mean cost per measured task (µUSD)", amount(m.mean_microusd_per_measured_task)),
    ]);
    page.push_str("</main><footer>— = unavailable or undefined. <span>User-supplied grades · Unverified</span></footer></body></html>");
    page
}
