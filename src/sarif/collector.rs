use crate::sarif::model::{
    ArtifactLocation, DefaultConfiguration, Driver, Help, Location, Message, PhysicalLocation,
    Region, Result as SarifResult, Rule, RuleProperties, Run, SarifLog, TextContent, Tool,
};
use crate::{
    Kid,
    diag::{self, DiagnosticCode, Pack, Severity},
};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Collects diagnostics and converts them to SARIF format
pub struct SarifCollector {
    diagnostics: Vec<DiagnosticData>,
    rules: BTreeMap<DiagnosticCode, RuleData>,
    base_url: Option<url::Url>,
    manifest_uri: String,
}

struct DiagnosticData {
    code: DiagnosticCode,
    severity: Severity,
    krates: smallvec::SmallVec<[Kid; 2]>,
    message: Message,
    locations: Vec<Location>,
    advisory_id: Option<String>,
}

struct RuleData {
    code: DiagnosticCode,
    severity: Severity,
    description: &'static str,
}

impl SarifCollector {
    pub fn new(workspace_root: impl Into<String>) -> Self {
        let root = crate::PathBuf::from(workspace_root.into());
        Self::with_base_dir(&root, &root)
    }

    /// Use the checkout as the SARIF base when the Cargo workspace is nested in it.
    pub fn with_base_dir(workspace_root: &crate::Path, base_dir: &crate::Path) -> Self {
        let base = if workspace_root.starts_with(base_dir) && base_dir.is_absolute() {
            base_dir
        } else {
            workspace_root
        };
        let base_url = url::Url::from_directory_path(base).ok();
        let manifest_uri = base_url
            .as_ref()
            .and_then(|base| {
                let manifest = url::Url::from_file_path(workspace_root.join("Cargo.toml")).ok()?;
                base.make_relative(&manifest)
            })
            .unwrap_or_else(|| "Cargo.toml".to_owned());

        Self {
            diagnostics: Vec::new(),
            rules: BTreeMap::new(),
            base_url,
            manifest_uri,
        }
    }

    pub fn add_diagnostics(&mut self, pack: Pack, files: &crate::diag::Files) {
        for diag in pack {
            let Some(code) = diag.code else {
                return;
            };

            // Filter out note and help severities - SARIF should only contain actionable issues
            if matches!(diag.diag.severity, Severity::Note | Severity::Help) {
                return;
            }

            let locations = diag
                .diag
                .labels
                .iter()
                .filter_map(|label| files.sarif_location(label).ok())
                .map(|mut location| {
                    let uri = &mut location.physical_location.artifact_location.uri;
                    if let Some(base) = &self.base_url
                        && let Some(relative) = uri.strip_prefix(base.as_str())
                    {
                        *uri = relative.to_owned();
                    }
                    location
                })
                .collect();

            let (message, advisory_id) = match diag.advisory {
                None | Some(diag::SerializedAdvisory::Json(_)) => {
                    (Message::text(diag.diag.message), None)
                }
                Some(diag::SerializedAdvisory::Sarif {
                    id,
                    title,
                    markdown,
                }) => (
                    Message {
                        text: title,
                        markdown: Some(markdown),
                    },
                    Some(id),
                ),
            };

            // Add to diagnostics
            self.diagnostics.push(DiagnosticData {
                code,
                krates: diag.graph_nodes.iter().map(|gn| gn.kid.clone()).collect(),
                severity: diag.diag.severity,
                message,
                locations,
                advisory_id,
            });

            // Add to rules if not already present
            self.rules.entry(code).or_insert(RuleData {
                code,
                severity: diag.diag.severity,
                description: code.description(),
            });
        }
    }

    pub fn generate_sarif(self) -> SarifLog {
        // Create rules from collected diagnostics
        let rules = self
            .rules
            .into_iter()
            .map(|(id, rule_data)| Rule {
                name: id.qualified_str(),
                id: id.qualified_str(),
                short_description: TextContent {
                    text: rule_data.description.to_owned(),
                },
                full_description: TextContent {
                    text: String::new(),
                },
                default_configuration: DefaultConfiguration {
                    level: severity_to_sarif_level(rule_data.severity).to_owned(),
                },
                help: Help(id),
                properties: RuleProperties {
                    tags: get_rule_tags(rule_data.code),
                    precision: "high",
                    problem_severity: severity_to_sarif_level(rule_data.severity),
                },
            })
            .collect();

        // Create results from diagnostics
        let results: Vec<SarifResult> = self
            .diagnostics
            .into_iter()
            .map(|diag| {
                let mut fingerprints = BTreeMap::new();
                let rule_id = diag.code.qualified_str();
                fingerprints.insert("cargo-deny/id".into(), rule_id.clone());

                if let Some(id) = diag.advisory_id {
                    fingerprints.insert("cargo-deny/advisory-id".into(), id);
                }

                if !diag.krates.is_empty() {
                    for (i, kid) in diag.krates.into_iter().enumerate() {
                        let mut fp = String::new();

                        // Avoid including this in the fingerprint as in most projects
                        // this will be almost every crate and would just be noise
                        if !kid.source().ends_with(tame_index::CRATES_IO_INDEX) {
                            fp.push_str(kid.source());
                            fp.push('#');
                        }

                        fp.push_str(kid.name());
                        fp.push('@');
                        fp.push_str(kid.version());

                        if i > 0 {
                            fingerprints.insert(format!("cargo-deny/krate{i}"), fp);
                        } else {
                            fingerprints.insert("cargo-deny/krate".into(), fp);
                        }
                    }
                } else {
                    for (i, loc) in diag.locations.iter().enumerate() {
                        let mut fp = String::new();

                        fp.push_str(&loc.physical_location.artifact_location.uri);
                        fp.push(':');
                        write!(
                            &mut fp,
                            "{}..{}",
                            loc.physical_location.region.byte_offset,
                            loc.physical_location.region.byte_offset
                                + loc.physical_location.region.byte_length
                        )
                        .unwrap();

                        if i > 0 {
                            fingerprints.insert(format!("cargo-deny/loc{i}"), fp);
                        } else {
                            fingerprints.insert("cargo-deny/loc".into(), fp);
                        }
                    }
                }

                // GitHub Code Scanning requires at least one location per result.
                // If no locations were found (e.g., for dependency advisories that only
                // reference Cargo.lock which is filtered out), add a fallback location
                // pointing to the workspace Cargo.toml since that's where dependencies are declared.
                let locations = if diag.locations.is_empty() {
                    vec![Location {
                        physical_location: PhysicalLocation {
                            artifact_location: ArtifactLocation {
                                uri: self.manifest_uri.clone(),
                            },
                            region: Region {
                                start_line: 1,
                                byte_offset: 0,
                                byte_length: 0,
                                snippet: None,
                                message: None,
                            },
                        },
                    }]
                } else {
                    diag.locations
                };

                SarifResult {
                    rule_id,
                    message: diag.message,
                    level: severity_to_sarif_level(diag.severity),
                    locations,
                    partial_fingerprints: fingerprints,
                }
            })
            .collect();

        SarifLog {
            runs: vec![Run {
                tool: Tool {
                    driver: Driver {
                        rules,
                        version: None,
                    },
                },
                results,
            }],
        }
    }
}

#[inline]
fn severity_to_sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Error | Severity::Bug => "error",
        Severity::Warning => "warning",
        Severity::Note | Severity::Help => "note",
    }
}

#[inline]
fn get_rule_tags(code: DiagnosticCode) -> &'static [&'static str] {
    match code {
        DiagnosticCode::Advisory(_) => &["security", "vulnerability"],
        DiagnosticCode::License(_) => &["license", "compliance"],
        DiagnosticCode::Bans(_) => &["dependencies", "supply-chain"],
        DiagnosticCode::Source(_) => &["sources", "supply-chain"],
        DiagnosticCode::General(_) => &["cargo-deny"],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diag::{Check, Diagnostic, Files, Label, general};

    #[test]
    fn checkout_relative_locations() {
        let root = crate::PathBuf::try_from(std::env::current_dir().unwrap()).unwrap();
        let checkout = root.join("repo");
        let workspace = checkout.join("my crate");
        let external = root.join("repo-other/deny.toml");
        let mut files = Files::new();
        let id = files.add(workspace.join("src/lib.rs"), "name");
        let other = files.add(&external, "rule");
        let mut pack = Pack::new(Check::Bans);
        let code = Some(DiagnosticCode::General(general::Code::Deprecated));
        pack.push((
            Diagnostic::warning().with_labels(vec![
                Label::primary(id, 0..4),
                Label::secondary(other, 0..4),
            ]),
            code,
        ));
        pack.push((Diagnostic::error(), code));

        let mut collector = SarifCollector::with_base_dir(&workspace, &checkout);
        collector.add_diagnostics(pack, &files);
        let log = collector.generate_sarif();
        let results = &log.runs[0].results;
        let uri = |i: usize, j: usize| {
            &results[i].locations[j]
                .physical_location
                .artifact_location
                .uri
        };
        assert_eq!(uri(0, 0), "my%20crate/src/lib.rs");
        assert_eq!(
            uri(0, 1),
            url::Url::from_file_path(external).unwrap().as_str()
        );
        assert_eq!(uri(1, 0), "my%20crate/Cargo.toml");
        assert_eq!(
            results[0].partial_fingerprints["cargo-deny/loc"],
            "my%20crate/src/lib.rs:0..4"
        );
    }
}
