use serde::Serialize;
use serde_json::Value;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ReportError {
    #[error("failed to serialize report: {0}")]
    Serialization(#[from] serde_json::Error),
}

pub fn render_json<T: Serialize>(report: &T) -> Result<String, ReportError> {
    Ok(serde_json::to_string_pretty(report)?)
}

pub fn render_markdown<T: Serialize>(title: &str, report: &T) -> Result<String, ReportError> {
    let value = serde_json::to_value(report)?;
    let mut output = format!("# {}\n\n", escape_markdown(title));
    match &value {
        Value::Object(fields) => {
            render_fields(fields, 2, &mut output);
        }
        _ => render_value(&value, "Result", 2, &mut output),
    }
    Ok(output)
}

fn render_fields(
    fields: &serde_json::Map<String, Value>,
    heading_level: usize,
    output: &mut String,
) {
    for (name, value) in fields {
        match value {
            Value::Object(nested) if !nested.is_empty() => {
                write_heading(name, heading_level, output);
                render_fields(nested, heading_level + 1, output);
            }
            Value::Array(values) => {
                write_heading(name, heading_level, output);
                if values.is_empty() {
                    output.push_str("- None recorded.\n\n");
                } else {
                    for (index, item) in values.iter().enumerate() {
                        match item {
                            Value::Object(nested) if !nested.is_empty() => {
                                write_heading(
                                    &format!("{} {}", name.trim_end_matches('s'), index + 1),
                                    heading_level + 1,
                                    output,
                                );
                                render_fields(nested, heading_level + 2, output);
                            }
                            Value::Array(_) => render_value(
                                item,
                                &format!("{} {}", name.trim_end_matches('s'), index + 1),
                                heading_level + 1,
                                output,
                            ),
                            _ => write_field(name, item, output),
                        }
                    }
                    output.push('\n');
                }
            }
            _ => write_field(name, value, output),
        }
    }
}

fn render_value(value: &Value, label: &str, heading_level: usize, output: &mut String) {
    match value {
        Value::Object(fields) => {
            write_heading(label, heading_level, output);
            render_fields(fields, heading_level + 1, output);
        }
        Value::Array(values) => {
            write_heading(label, heading_level, output);
            if values.is_empty() {
                output.push_str("- None recorded.\n\n");
            } else {
                for (index, item) in values.iter().enumerate() {
                    render_value(
                        item,
                        &format!("{} {}", label.trim_end_matches('s'), index + 1),
                        heading_level + 1,
                        output,
                    );
                }
            }
        }
        _ => write_field(label, value, output),
    }
}

fn write_heading(heading: &str, level: usize, output: &mut String) {
    let level = level.min(6);
    output.push_str(&"#".repeat(level));
    output.push(' ');
    output.push_str(&escape_markdown(heading));
    output.push_str("\n\n");
}

fn write_field(name: &str, value: &Value, output: &mut String) {
    output.push_str("- **");
    output.push_str(&escape_markdown(name));
    output.push_str("**: ");
    output.push_str(&format_value(value));
    output.push('\n');
}

fn format_value(value: &Value) -> String {
    match value {
        Value::Null => "Not recorded.".to_owned(),
        Value::Bool(value) => value.to_string(),
        Value::Number(value) => value.to_string(),
        Value::String(value) => escape_markdown(value),
        Value::Array(values) if values.is_empty() => "None recorded.".to_owned(),
        Value::Array(values) => values
            .iter()
            .map(format_value)
            .collect::<Vec<_>>()
            .join(", "),
        Value::Object(_) => "[structured value]".to_owned(),
    }
}

fn escape_markdown(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('`', "\\`")
        .replace('*', "\\*")
        .replace('_', "\\_")
        .replace('[', "\\[")
        .replace(']', "\\]")
        .replace('|', "\\|")
        .replace('\n', "<br>")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Serialize;

    #[derive(Serialize)]
    struct ExampleReport {
        status: &'static str,
        findings: Vec<ExampleFinding>,
    }

    #[derive(Serialize)]
    struct ExampleFinding {
        subject: &'static str,
        evidence_refs: Vec<&'static str>,
        unresolved_assumptions: Vec<&'static str>,
    }

    #[test]
    fn renders_nested_report_as_readable_markdown() {
        let report = ExampleReport {
            status: "unresolved",
            findings: vec![ExampleFinding {
                subject: "0xabc|def",
                evidence_refs: vec!["chain:1"],
                unresolved_assumptions: Vec::new(),
            }],
        };
        let markdown = render_markdown("Security drift", &report).expect("render report");

        assert!(markdown.starts_with("# Security drift\n"));
        assert!(markdown.contains("**status**: unresolved"));
        assert!(markdown.contains("0xabc\\|def"));
        assert!(markdown.contains("chain:1"));
        assert!(markdown.contains("None recorded."));
    }

    #[test]
    fn renders_json_without_changing_the_serialized_shape() {
        let report = ExampleReport {
            status: "partial",
            findings: Vec::new(),
        };
        let json = render_json(&report).expect("render JSON");
        let value: Value = serde_json::from_str(&json).expect("parse JSON");

        assert_eq!(value["status"], "partial");
        assert_eq!(value["findings"], serde_json::json!([]));
    }
}
