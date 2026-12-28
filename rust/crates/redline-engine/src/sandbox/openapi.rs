//! Prevalidation of OpenAPI references before an adapter starts.
//!
//! Every field a consumer may load is checked: `$ref`, `$dynamicRef`,
//! `$recursiveRef`, `operationRef`, `externalValue`, `discriminator` mappings
//! and schema dialects. Only local references inside the copy of the document
//! and explicitly allowlisted HTTPS hosts are accepted. `file://` is refused
//! unconditionally, `$id` is refused because it moves the base of every
//! relative reference, and every local target is canonicalized and checked
//! against the copy root.

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

use serde_json::Value;

const MAX_DEPTH: usize = 16;
const REFERENCE_FIELDS: &[&str] = &[
    "$ref",
    "$dynamicRef",
    "$recursiveRef",
    "operationRef",
    "externalValue",
];
const DIALECT_FIELDS: &[&str] = &["$schema", "jsonSchemaDialect"];
/// Dialect identifiers that validators carry themselves and never fetch.
const KNOWN_DIALECTS: &[&str] = &[
    "https://json-schema.org/draft/2020-12/schema",
    "https://json-schema.org/draft/2019-09/schema",
    "http://json-schema.org/draft-07/schema#",
    "http://json-schema.org/draft-04/schema#",
    "https://spec.openapis.org/oas/3.1/dialect/base",
];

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
    // Referenced files are walked, not inlined: the document stays as it is.
    let current = Document::new(PathBuf::new(), 0, &document_value);
    validate_value(&mut document_value, &current, &mut state)?;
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

/// One file of the copy while it is walked.
struct Document {
    file: PathBuf,
    depth: usize,
    /// Names a `discriminator` mapping may use instead of a reference.
    components: BTreeSet<String>,
}

impl Document {
    fn new(file: PathBuf, depth: usize, value: &Value) -> Self {
        let components = value
            .pointer("/components/schemas")
            .and_then(Value::as_object)
            .map(|schemas| schemas.keys().cloned().collect())
            .unwrap_or_default();
        Self {
            file,
            depth,
            components,
        }
    }
}

/// Parses JSON or YAML. Duplicate keys are refused: consumers disagree on which
/// value wins, so one of them could load what was never checked.
fn parse_document(document: &str) -> Result<Value, OpenApiError> {
    let parsed = serde_json::from_str::<serde_yaml_ng::Value>(document)
        .or_else(|_| serde_yaml_ng::from_str::<serde_yaml_ng::Value>(document))
        .map_err(|error| OpenApiError::Parse(error.to_string()))?;
    to_json(parsed)
}

fn to_json(value: serde_yaml_ng::Value) -> Result<Value, OpenApiError> {
    use serde_yaml_ng::Value as Yaml;

    let unsupported = || OpenApiError::Parse("unsupported YAML value".to_owned());
    Ok(match value {
        Yaml::Null => Value::Null,
        Yaml::Bool(flag) => Value::Bool(flag),
        Yaml::Number(number) => serde_json::to_value(number).map_err(|_| unsupported())?,
        Yaml::String(text) => Value::String(text),
        Yaml::Sequence(items) => {
            Value::Array(items.into_iter().map(to_json).collect::<Result<_, _>>()?)
        }
        Yaml::Mapping(mapping) => {
            let mut object = serde_json::Map::new();
            for (key, item) in mapping {
                let key = match key {
                    Yaml::String(text) => text,
                    Yaml::Number(number) => number.to_string(),
                    Yaml::Bool(flag) => flag.to_string(),
                    _ => return Err(unsupported()),
                };
                if object.insert(key, to_json(item)?).is_some() {
                    return Err(OpenApiError::Parse("duplicate key".to_owned()));
                }
            }
            Value::Object(object)
        }
        Yaml::Tagged(_) => return Err(unsupported()),
    })
}

fn validate_value(
    value: &mut Value,
    current: &Document,
    state: &mut WalkState<'_>,
) -> Result<(), OpenApiError> {
    match value {
        Value::Object(map) => {
            if let Some(id) = map.get("$id").and_then(Value::as_str) {
                return Err(OpenApiError::ForbiddenReference(format!("$id {id}")));
            }
            for (key, child) in map.iter() {
                let Some(text) = child.as_str() else {
                    continue;
                };
                if REFERENCE_FIELDS.contains(&key.as_str())
                    || (DIALECT_FIELDS.contains(&key.as_str()) && !KNOWN_DIALECTS.contains(&text))
                {
                    resolve_reference(text, current, state)?;
                }
            }
            if let Some(discriminator) = map.get("discriminator").and_then(Value::as_object) {
                let mapped = discriminator
                    .get("mapping")
                    .and_then(Value::as_object)
                    .into_iter()
                    .flat_map(|mapping| mapping.values())
                    .chain(discriminator.get("defaultMapping"))
                    .filter_map(Value::as_str);
                for target in mapped {
                    if !current.components.contains(target) {
                        resolve_reference(target, current, state)?;
                    }
                }
            }
            for child in map.values_mut() {
                validate_value(child, current, state)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                validate_value(item, current, state)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn resolve_reference(
    reference: &str,
    current: &Document,
    state: &mut WalkState<'_>,
) -> Result<(), OpenApiError> {
    // URL parsers drop tabs and newlines and read a backslash as a slash, so
    // such a reference means something else to the consumer than to us.
    if reference.is_empty()
        || reference
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return Err(OpenApiError::ForbiddenReference(reference.to_owned()));
    }
    let lower = reference.to_ascii_lowercase();
    if lower.starts_with("https://") {
        let host = remote_host(reference)
            .ok_or_else(|| OpenApiError::ForbiddenReference(reference.to_owned()))?;
        if !state
            .policy
            .allowed_remote_hosts
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&host))
        {
            return Err(OpenApiError::ForbiddenReference(reference.to_owned()));
        }
        state.remote.push(reference.to_owned());
        return Ok(());
    }
    // A colon before the first slash, query or fragment is a scheme.
    let first = reference.split(['/', '?', '#']).next().unwrap_or_default();
    if first.contains(':') {
        return Err(OpenApiError::ForbiddenScheme(reference.to_owned()));
    }
    let file_part = reference.split('#').next().unwrap_or_default();
    if file_part.is_empty() {
        // Internal reference inside the current document.
        return Ok(());
    }
    if file_part.starts_with('/') || file_part.contains(['%', '?']) {
        return Err(OpenApiError::OutsideCopy(reference.to_owned()));
    }
    if current.depth >= MAX_DEPTH {
        return Err(OpenApiError::TooDeep);
    }
    let current_dir = current
        .file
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
    if !canonical.is_file() {
        return Err(OpenApiError::MissingFile(canonical.display().to_string()));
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
    let nested = Document::new(relative_target, current.depth + 1, &target);
    validate_value(&mut target, &nested, state)?;
    Ok(())
}

/// Host of a reference that already starts with `https://` in any case.
fn remote_host(reference: &str) -> Option<String> {
    let rest = reference.get("https://".len()..)?;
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

    /// B10: every reference-bearing field and every base change is checked.
    #[test]
    fn no_field_smuggles_a_reference_past_the_check() {
        let root = root();
        std::fs::write(root.join("passwd"), "{}").unwrap();
        std::fs::write(
            root.join("nested.yaml"),
            "discriminator:\n  propertyName: t\n  mapping:\n    a: 'file:///etc/passwd'\n",
        )
        .unwrap();
        for document in [
            r#"{"components":{"schemas":{"A":{"$id":"file:///etc/x","$ref":"passwd"}}}}"#,
            r#"{"components":{"schemas":{"A":{"$id":"https://evil.example.com/x","$ref":"passwd"}}}}"#,
            r#"{"components":{"schemas":{"A":{"$id":"../../","$ref":"passwd"}}}}"#,
            r#"{"discriminator":{"propertyName":"t","mapping":{"a":"file:///etc/passwd"}}}"#,
            r#"{"discriminator":{"propertyName":"t","mapping":{"a":"../secret"}}}"#,
            r#"{"discriminator":{"propertyName":"t","defaultMapping":"https://evil.example.com/s"}}"#,
            r#"{"examples":{"a":{"externalValue":"file:///etc/passwd"}}}"#,
            r#"{"examples":{"a":{"externalValue":"https://evil.example.com/x"}}}"#,
            r##"{"links":{"a":{"operationRef":"file:///etc/passwd#/x"}}}"##,
            r#"{"$dynamicRef":"file:///etc/passwd"}"#,
            r#"{"$recursiveRef":"file:///etc/passwd"}"#,
            r#"{"jsonSchemaDialect":"file:///etc/passwd"}"#,
            r#"{"$schema":"https://evil.example.com/meta"}"#,
            r#"{"$ref":"fi\nle:///etc/passwd"}"#,
            r#"{"$ref":" file:///etc/passwd"}"#,
            r#"{"$ref":"..\\outside.json"}"#,
            r#"{"$ref":"//evil.example.com/x"}"#,
            r#"{"$ref":"https://schemas.example.com\\@evil.example.com/x"}"#,
            r#"{"$ref":"nested.yaml"}"#,
            r##"{"$ref":"file:///etc/passwd","$ref":"#/x"}"##,
            "a: &ref\n  $ref: 'file:///etc/passwd'\nb: *ref\n",
            "a:\n  <<: {$ref: 'file:///etc/passwd'}\n",
        ] {
            assert!(
                validate_openapi_refs(document, &policy(&root)).is_err(),
                "{document}"
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn component_names_and_known_dialects_stay_valid() {
        let root = root();
        let document = r##"{
            "openapi": "3.1.0",
            "jsonSchemaDialect": "https://spec.openapis.org/oas/3.1/dialect/base",
            "components": {"schemas": {
                "Pet": {"discriminator": {"propertyName": "t",
                    "mapping": {"dog": "pet.Dog", "cat": "#/components/schemas/pet.Dog"}}},
                "pet.Dog": {"$schema": "https://json-schema.org/draft/2020-12/schema"}
            }},
            "paths": {"/a": {"get": {"responses": {"200": {}}}}}
        }"##;
        validate_openapi_refs(document, &policy(&root)).unwrap();
        validate_openapi_refs(
            "paths:\n  /a:\n    responses:\n      200: {}\n",
            &policy(&root),
        )
        .unwrap();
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
