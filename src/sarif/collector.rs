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
    rules: BTreeMap<String, RuleData>,
    workspace_root: String,
}

struct DiagnosticData {
    code: DiagnosticCode,
    rule_id: String,
    severity: Severity,
    krates: smallvec::SmallVec<[Kid; 2]>,
    message: Message,
    locations: Vec<Location>,
    advisory_id: Option<String>,
}

struct RuleData {
    code: DiagnosticCode,
    severity: Severity,
    short_description: String,
    full_description: String,
}

impl SarifCollector {
    pub fn new(workspace_root: impl Into<String>) -> Self {
        Self {
            diagnostics: Vec::new(),
            rules: BTreeMap::new(),
            workspace_root: workspace_root.into(),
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

            let krates: smallvec::SmallVec<[Kid; 2]> =
                diag.graph_nodes.iter().map(|gn| gn.kid.clone()).collect();

            let (rule_id, short_description, full_description) =
                if let Some(advisory_id) = &advisory_id {
                    let rule_id = format!("{}/{advisory_id}", code.qualified_str());
                    let short_description = if let Some(krate) = krates.first() {
                        format!("{advisory_id} ({}): {}", krate.name(), message.text)
                    } else {
                        format!("{advisory_id}: {}", message.text)
                    };
                    (rule_id, short_description, code.description().to_owned())
                } else {
                    (
                        code.qualified_str(),
                        code.description().to_owned(),
                        String::new(),
                    )
                };

            // Add to diagnostics
            self.diagnostics.push(DiagnosticData {
                code,
                rule_id: rule_id.clone(),
                krates,
                severity: diag.diag.severity,
                message,
                locations,
                advisory_id,
            });

            // Add to rules if not already present
            self.rules.entry(rule_id).or_insert(RuleData {
                code,
                severity: diag.diag.severity,
                short_description,
                full_description,
            });
        }
    }

    pub fn generate_sarif(self) -> SarifLog {
        // Create rules from collected diagnostics
        let rules = self
            .rules
            .into_iter()
            .map(|(id, rule_data)| Rule {
                name: id.clone(),
                id,
                short_description: TextContent {
                    text: rule_data.short_description,
                },
                full_description: TextContent {
                    text: rule_data.full_description,
                },
                default_configuration: DefaultConfiguration {
                    level: severity_to_sarif_level(rule_data.severity).to_owned(),
                },
                help: Help(rule_data.code),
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
                fingerprints.insert("cargo-deny/id".into(), diag.code.qualified_str());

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
                    let fallback_uri = if self.workspace_root.is_empty() {
                        "Cargo.toml".to_string()
                    } else {
                        format!("{}/Cargo.toml", self.workspace_root)
                    };
                    vec![Location {
                        physical_location: PhysicalLocation {
                            artifact_location: ArtifactLocation { uri: fallback_uri },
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
                    rule_id: diag.rule_id,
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
