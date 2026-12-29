use serde::Serialize;
use std::{collections::HashSet, env, fs, path::{Path, PathBuf}};
use tree_sitter::{Language, Node, Parser};

#[derive(Serialize)]
struct Finding {
    algorithm: String,
    source: String,
    start_byte: usize,
    evidence: String,
}

fn walk(node: Node, source: &str, path: &Path, findings: &mut Vec<Finding>, seen: &mut HashSet<(String, usize)>) {
    let text = node.utf8_text(source.as_bytes()).unwrap_or("");
    let upper = text.to_ascii_uppercase();
    if node.child_count() == 0 {
        for algorithm in ["RSA", "ECDSA", "ECDH", "SHA1", "SHA-1", "MD5", "DES", "AES"] {
            let key = (algorithm.to_string(), node.start_byte());
            if upper.contains(algorithm) && seen.insert(key) {
            findings.push(Finding {
                algorithm: algorithm.to_string(),
                source: path.display().to_string(),
                start_byte: node.start_byte(),
                evidence: text.chars().take(240).collect(),
            });
            break;
            }
        }
    }
    for index in 0..node.child_count() {
        if let Some(child) = node.child(index) {
            walk(child, source, path, findings, seen);
        }
    }
}

fn rust_files(root: &Path) -> Vec<PathBuf> {
    if root.is_file() { return vec![root.to_path_buf()]; }
    let mut files = Vec::new();
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() { files.extend(rust_files(&path)); }
            else if path.extension().and_then(|ext| ext.to_str()) == Some("rs") { files.push(path); }
        }
    }
    files
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = env::args().nth(1).ok_or("usage: cryptobom-guard-rust-ast <path>")?;
    let language: Language = tree_sitter_rust::LANGUAGE.into();
    let mut parser = Parser::new();
    parser.set_language(&language)?;
    let mut findings = Vec::new();
    for path in rust_files(Path::new(&root)) {
        let source = fs::read_to_string(&path)?;
        if let Some(tree) = parser.parse(&source, None) {
            let mut seen = HashSet::new();
            walk(tree.root_node(), &source, &path, &mut findings, &mut seen);
        }
    }
    println!("{}", serde_json::to_string_pretty(&findings)?);
    Ok(())
}
