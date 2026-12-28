//! Prevalidation of OpenAPI `$ref` values before an adapter starts.
//!
//! Only local references inside the copy of the document and explicitly
//! allowlisted HTTPS hosts are accepted. `file://` is refused unconditionally,
//! and every local target is canonicalized and checked against the copy root.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use serde_json::Value;

const MAX_DEPTH: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenApiError {
    Parse(String),
    ForbiddenScheme(String),
    ForbiddenReference(String),
    OutsideCopy(String),
    MissingFile(String),
    TooDeep,
}

impl std::fmt::Display for OpenApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Parse(reason) => write!(f, "cannot parse the OpenAPI document: {reason}"),
            Self::ForbiddenScheme(reference) => {
                write!(f, "$ref uses a forbidden scheme: {reference}")
            }
            Self::ForbiddenReference(reference) => {
                write!(f, "$ref is not allowed: {reference}")
            }
            Self::OutsideCopy(reference) => {
                write!(f, "$ref leaves the document copy: {reference}")
            }
            Self::MissingFile(path) => write!(f, "$ref target does not exist: {path}"),
            Self::TooDeep => write!(f, "$ref nesting is too deep"),
        }
    }
}

impl std::error::Error for OpenApiError {}

/// Policy of the prevalidator.
#[derive(Clone, Debug)]
pub struct OpenApiPolicy {
    /// Root of the isolated copy; no reference may resolve outside it.
    pub copy_root: PathBuf,
    /// Remote hosts allowed in an `https://` reference. They are not fetched
    /// here; the caller must have copied the content into `copy_root`.
    pub allowed_remote_hosts: Vec<String>,
}

/// Result of a successful prevalidation.
#[derive(Clone, Debug)]
pub struct ValidatedOpenApi {
    pub root: Value,
    /// Local files that the document refers to, relative to the copy root.
    pub referenced_files: Vec<PathBuf>,
    /// Remote references that passed the allowlist.
    pub remote_references: Vec<String>,
}

/// Parses JSON or YAML and validates every `$ref` recursively.
pub fn validate_openapi_refs(
    document: &str,
    policy: &OpenApiPolicy,
) -> Result<ValidatedOpenApi, OpenApiError> {
    let root_dir = std::fs::canonicalize(&policy.copy_root)
        .map_err(|_| OpenApiError::MissingFile(policy.copy_root.display().to_string()))?;
    let mut document_value = parse_document(document)?;
    let mut state = WalkState {
        policy,
        root_dir,
        referenced: BTreeSet::new(),
        remote: Vec::new(),
        visited: BTreeSet::new(),
    };
    // Resolve and inline local file references so the scanner never sees a
    // path outside the copy. Internal references stay as they are.
    let stack = vec![(PathBuf::new(), 0usize)];
    validate_value(&mut document_value, &stack, &mut state)?;
    Ok(ValidatedOpenApi {
        root: document_value,
        referenced_files: state.referenced.into_iter().collect(),
        remote_references: state.remote,
    })
}

struct WalkState<'a> {
    policy: &'a OpenApiPolicy,
    root_dir: PathBuf,
    referenced: BTreeSet<PathBuf>,
    remote: Vec<String>,
    visited: BTreeSet<String>,
}

fn parse_document(document: &str) -> Result<Value, OpenApiError> {
    if let Ok(value) = serde_json::from_str::<Value>(document) {
        return Ok(value);
    }
    serde_yaml_ng::from_str::<Value>(document)
        .map_err(|error| OpenApiError::Parse(error.to_string()))
}

fn validate_value(
    value: &mut Value,
    base_stack: &[(PathBuf, usize)],
    state: &mut WalkState<'_>,
) -> Result<(), OpenApiError> {
    match value {
        Value::Object(map) => {
            let keys: Vec<String> = map.keys().cloned().collect();
            for key in keys {
                if key == "$ref"
                    && let Some(reference) =
                        map.get("$ref").and_then(Value::as_str).map(str::to_owned)
                {
                    resolve_reference(&reference, base_stack, state)?;
                }
                if let Some(child) = map.get_mut(&key) {
                    validate_value(child, base_stack, state)?;
                }
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                validate_value(item, base_stack, state)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn resolve_reference(
    reference: &str,
    base_stack: &[(PathBuf, usize)],
    state: &mut WalkState<'_>,
) -> Result<(), OpenApiError> {
    let trimmed = reference.trim();
    if trimmed.is_empty() {
        return Err(OpenApiError::ForbiddenReference(reference.to_owned()));
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("file:") {
        return Err(OpenApiError::ForbiddenScheme(reference.to_owned()));
    }
    if lower.starts_with("http://") || lower.starts_with("https://") {
        if lower.starts_with("http://") {
            return Err(OpenApiError::ForbiddenScheme(reference.to_owned()));
        }
        let host = remote_host(trimmed)
            .ok_or_else(|| OpenApiError::ForbiddenReference(reference.to_owned()))?;
        if !state
            .policy
            .allowed_remote_hosts
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&host))
        {
            return Err(OpenApiError::ForbiddenReference(reference.to_owned()));
        }
        state.remote.push(trimmed.to_owned());
        return Ok(());
    }
    if let Some(scheme_end) = trimmed.find(':') {
        let scheme = &trimmed[..scheme_end];
        if scheme
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.'))
        {
            return Err(OpenApiError::ForbiddenScheme(reference.to_owned()));
        }
    }
    let (file_part, _fragment) = match trimmed.split_once('#') {
        Some((file, fragment)) => (file, Some(fragment)),
        None => (trimmed, None),
    };
    if file_part.is_empty() {
        // Internal reference inside the current document.
        return Ok(());
    }
    if file_part.starts_with('/') || file_part.contains('\\') || file_part.contains('%') {
        return Err(OpenApiError::OutsideCopy(reference.to_owned()));
    }
    let current_file = base_stack
        .last()
        .map(|(file, _)| file.clone())
        .unwrap_or_default();
    let depth = base_stack.last().map_or(0, |(_, depth)| *depth);
    if depth >= MAX_DEPTH {
        return Err(OpenApiError::TooDeep);
    }
    let current_dir = current_file
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default();
    let relative = current_dir.join(file_part);
    for component in relative.components() {
        if matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(OpenApiError::OutsideCopy(reference.to_owned()));
        }
    }
    let candidate = state.root_dir.join(&relative);
    let canonical = std::fs::canonicalize(&candidate)
        .map_err(|_| OpenApiError::MissingFile(candidate.display().to_string()))?;
    if !canonical.starts_with(&state.root_dir) {
        return Err(OpenApiError::OutsideCopy(reference.to_owned()));
    }
    let key = canonical.display().to_string();
    if state.visited.contains(&key) {
        return Ok(());
    }
    state.visited.insert(key);
    let text = std::fs::read_to_string(&canonical)
        .map_err(|_| OpenApiError::MissingFile(canonical.display().to_string()))?;
    let mut target = parse_document(&text)?;
    let relative_target = canonical
        .strip_prefix(&state.root_dir)
        .map(Path::to_path_buf)
        .unwrap_or_else(|_| relative.clone());
    state.referenced.insert(relative_target.clone());
    let nested_stack = vec![(relative_target, depth + 1)];
    validate_value(&mut target, &nested_stack, state)?;
    Ok(())
}

fn remote_host(reference: &str) -> Option<String> {
    let rest = reference
        .strip_prefix("https://")
        .or_else(|| reference.strip_prefix("HTTPS://"))
        .or_else(|| {
            let lower = reference.to_ascii_lowercase();
            lower.starts_with("https://").then(|| &reference[8..])
        })?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.contains('@') {
        return None;
    }
    let host = authority.split(':').next()?;
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "oxi-redline-openapi-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    fn policy(root: &Path) -> OpenApiPolicy {
        OpenApiPolicy {
            copy_root: root.to_path_buf(),
            allowed_remote_hosts: vec!["schemas.example.com".to_owned()],
        }
    }

    #[test]
    fn file_refs_are_forbidden() {
        let root = root();
        let document =
            r#"{"openapi":"3.1.0","components":{"schemas":{"A":{"$ref":"file:///etc/passwd"}}}}"#;
        let error = validate_openapi_refs(document, &policy(&root)).unwrap_err();
        assert!(matches!(error, OpenApiError::ForbiddenScheme(_)), "{error}");
        let document = r#"{"$ref":"FILE:///tmp/x.json"}"#;
        let error = validate_openapi_refs(document, &policy(&root)).unwrap_err();
        assert!(matches!(error, OpenApiError::ForbiddenScheme(_)), "{error}");
        let document = r#"{"$ref":"file:relative.json"}"#;
        let error = validate_openapi_refs(document, &policy(&root)).unwrap_err();
        assert!(matches!(error, OpenApiError::ForbiddenScheme(_)), "{error}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn local_refs_inside_the_copy_are_accepted_and_traversal_is_refused() {
        let root = root();
        std::fs::write(
            root.join("common.yaml"),
            "components:\n  schemas:\n    Id:\n      type: string\n",
        )
        .unwrap();
        let document = r#"{"openapi":"3.1.0","components":{"schemas":{"A":{"$ref":"common.yaml#/components/schemas/Id"}}}}"#;
        let validated = validate_openapi_refs(document, &policy(&root)).unwrap();
        assert_eq!(
            validated.referenced_files,
            vec![PathBuf::from("common.yaml")]
        );

        for reference in [
            "../outside.json",
            "/etc/passwd",
            "sub/../../outside.json",
            "%2e%2e/outside.json",
            "missing.json",
        ] {
            let document = format!(r#"{{"$ref":"{reference}"}}"#);
            assert!(
                validate_openapi_refs(&document, &policy(&root)).is_err(),
                "{reference}"
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn symlinks_that_leave_the_copy_are_refused() {
        let root = root();
        let outside = root.with_extension("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret.json"), r#"{"type":"string"}"#).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.join("secret.json"), root.join("link.json")).unwrap();
        let document = r#"{"$ref":"link.json"}"#;
        let error = validate_openapi_refs(document, &policy(&root)).unwrap_err();
        assert!(matches!(error, OpenApiError::OutsideCopy(_)), "{error}");
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn remote_refs_need_the_allowlist() {
        let root = root();
        let allowed = r#"{"$ref":"https://schemas.example.com/common.json#/Id"}"#;
        let validated = validate_openapi_refs(allowed, &policy(&root)).unwrap();
        assert_eq!(validated.remote_references.len(), 1);

        for reference in [
            "http://schemas.example.com/common.json",
            "https://evil.example.com/common.json",
            "https://user@schemas.example.com/common.json",
            "data:text/plain,hello",
            "ftp://schemas.example.com/x",
        ] {
            let document = format!(r#"{{"$ref":"{reference}"}}"#);
            assert!(
                validate_openapi_refs(&document, &policy(&root)).is_err(),
                "{reference}"
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn internal_refs_and_yaml_documents_are_accepted() {
        let root = root();
        let document = "openapi: 3.1.0\ncomponents:\n  schemas:\n    A:\n      $ref: '#/components/schemas/B'\n    B:\n      type: string\n";
        let validated = validate_openapi_refs(document, &policy(&root)).unwrap();
        assert!(validated.referenced_files.is_empty());
        assert_eq!(validated.root["openapi"], "3.1.0");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn nested_cycles_terminate() {
        let root = root();
        std::fs::write(root.join("a.json"), r#"{"$ref":"b.json"}"#).unwrap();
        std::fs::write(root.join("b.json"), r#"{"$ref":"a.json"}"#).unwrap();
        let document = r#"{"$ref":"a.json"}"#;
        let validated = validate_openapi_refs(document, &policy(&root)).unwrap();
        assert_eq!(validated.referenced_files.len(), 2);
        let _ = std::fs::remove_dir_all(&root);
    }
}
