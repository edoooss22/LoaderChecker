//! Compilation of YARA rule files into a single shareable `Rules` set.

use std::path::PathBuf;
use std::sync::Arc;

use yara_x::{Compiler, Rules, SourceCode};

pub struct CompileOutcome {
    pub rules: Arc<Rules>,
    /// `(namespace, identifier)` for every compiled rule.
    pub rule_names: Vec<(String, String)>,
}

/// Compiles the given `.yar`/`.yara` files. Each file is placed in its own
/// namespace so that identically named rules across files do not collide.
pub fn compile_files(files: &[PathBuf]) -> Result<CompileOutcome, String> {
    if files.is_empty() {
        return Err("No rule files selected.".to_string());
    }

    let mut compiler = Compiler::new();

    for (i, f) in files.iter().enumerate() {
        let src = std::fs::read_to_string(f)
            .map_err(|e| format!("Cannot read {}: {e}", f.display()))?;

        let stem = f.file_stem().and_then(|s| s.to_str()).unwrap_or("rules");
        let ns = format!("f{i}_{stem}");
        compiler.new_namespace(&ns);

        let origin = f
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("rules.yar")
            .to_string();

        compiler
            .add_source(SourceCode::from(src.as_str()).with_origin(&origin))
            .map_err(|e| format!("Error compiling {origin}:\n{e}"))?;
    }

    let rules = compiler.build();

    let rule_names: Vec<(String, String)> = rules
        .iter()
        .map(|r| (r.namespace().to_string(), r.identifier().to_string()))
        .collect();

    Ok(CompileOutcome {
        rules: Arc::new(rules),
        rule_names,
    })
}
