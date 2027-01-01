use std::any::Any;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

use serde_json::{Value, json};
use uuid::Uuid;

use crate::tools::{BoxFuture, ToolContext, ToolError, ToolHandler};

pub const MAX_WORKSPACE_FILE_BYTES: usize = 256 * 1024;
pub const BLOCKED_VAULT_SEGMENTS: &[&str] = &[
    ".obsidian",
    ".git",
    ".trash",
    ".env",
    ".ssh",
    ".aws",
    ".kube",
    ".gnupg",
    "id_rsa",
    "id_ed25519",
];

#[cfg(target_os = "macos")]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
const UNIX_O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    unix,
    not(target_os = "macos"),
    not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86"))),
    not(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))
))]
const UNIX_O_NOFOLLOW: i32 = 0;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FsToolsConfig {
    pub workspace_root: Option<PathBuf>,
    pub vault_root: Option<PathBuf>,
}

impl FsToolsConfig {
    pub fn from_env() -> Result<Self, String> {
        let workspace_root = parse_optional_dir_env("MUSE_WORKSPACE_ROOT")?;
        let vault_root = parse_optional_dir_env("MUSE_VAULT_ROOT")?;
        Ok(Self {
            workspace_root,
            vault_root,
        })
    }
}

fn parse_optional_dir_env(var: &str) -> Result<Option<PathBuf>, String> {
    match std::env::var(var) {
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(e) => Err(format!("invalid {var}: {e}")),
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            let canonical = fs::canonicalize(trimmed)
                .map_err(|e| format!("{var} path '{trimmed}' is not accessible: {e}"))?;
            if !canonical.is_dir() {
                return Err(format!("{var} path '{trimmed}' is not a directory"));
            }
            Ok(Some(canonical))
        }
    }
}

fn validate_relative_path(raw: &str, require_file_name: bool) -> Result<PathBuf, ToolError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ToolError::InvalidArguments(
            "path must be a non-empty relative path".into(),
        ));
    }
    if trimmed.contains('\0') || trimmed.contains('\\') {
        return Err(ToolError::InvalidArguments(
            "path contains forbidden characters".into(),
        ));
    }
    if trimmed.starts_with('/') {
        return Err(ToolError::InvalidArguments(
            "absolute paths are not allowed".into(),
        ));
    }
    let path = Path::new(trimmed);
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Normal(seg) => {
                if seg.is_empty() {
                    continue;
                }
                normalized.push(seg);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ToolError::InvalidArguments(
                    "path traversal is not allowed".into(),
                ));
            }
        }
    }
    if normalized.as_os_str().is_empty() {
        return Err(ToolError::InvalidArguments(
            "path must point to a file inside root".into(),
        ));
    }
    if require_file_name && normalized.file_name().is_none() {
        return Err(ToolError::InvalidArguments(
            "path must include a file name".into(),
        ));
    }
    Ok(normalized)
}

fn resolve_tenant_root(base_root: &Path, tenant_id: Uuid) -> Result<PathBuf, ToolError> {
    let canonical_base = fs::canonicalize(base_root)
        .map_err(|e| ToolError::InvalidArguments(format!("root directory error: {e}")))?;
    let candidate = canonical_base.join(tenant_id.to_string());
    let canonical_tenant = fs::canonicalize(&candidate)
        .map_err(|_| ToolError::InvalidArguments("tenant directory not provisioned".into()))?;
    if !canonical_tenant.is_dir()
        || !canonical_tenant.starts_with(&canonical_base)
        || canonical_tenant == canonical_base
    {
        return Err(ToolError::InvalidArguments(
            "tenant directory escapes base root".into(),
        ));
    }
    Ok(canonical_tenant)
}

fn contains_blocked_vault_segment(rel: &Path) -> bool {
    for comp in rel.components() {
        if let Component::Normal(seg) = comp {
            let lower = seg.to_string_lossy().to_ascii_lowercase();
            if BLOCKED_VAULT_SEGMENTS.iter().any(|b| *b == lower) {
                return true;
            }
        }
    }
    false
}

fn open_nofollow_read(path: &Path) -> Result<fs::File, ToolError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    if UNIX_O_NOFOLLOW != 0 {
        opts.custom_flags(UNIX_O_NOFOLLOW);
    }
    opts.open(path)
        .map_err(|e| ToolError::InvalidArguments(format!("cannot open file: {e}")))
}

fn read_bounded_utf8(file: fs::File) -> Result<(String, usize), ToolError> {
    let meta = file
        .metadata()
        .map_err(|e| ToolError::InvalidArguments(format!("cannot stat file: {e}")))?;
    if !meta.is_file() {
        return Err(ToolError::InvalidArguments(
            "target path is not a regular file".into(),
        ));
    }
    if meta.len() > MAX_WORKSPACE_FILE_BYTES as u64 {
        return Err(ToolError::InvalidArguments(format!(
            "file exceeds max size of {MAX_WORKSPACE_FILE_BYTES} bytes"
        )));
    }
    let mut buf = Vec::new();
    file.take((MAX_WORKSPACE_FILE_BYTES + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|e| ToolError::InvalidArguments(format!("failed reading file: {e}")))?;
    if buf.len() > MAX_WORKSPACE_FILE_BYTES {
        return Err(ToolError::InvalidArguments(format!(
            "file exceeds max size of {MAX_WORKSPACE_FILE_BYTES} bytes"
        )));
    }
    let bytes = buf.len();
    let content = String::from_utf8(buf)
        .map_err(|_| ToolError::InvalidArguments("file content is not valid UTF-8".into()))?;
    Ok((content, bytes))
}

pub struct WorkspaceReadHandler {
    root: PathBuf,
}

impl WorkspaceReadHandler {
    pub fn new(root: PathBuf) -> Result<Self, String> {
        let canonical = fs::canonicalize(&root)
            .map_err(|e| format!("workspace root '{}' invalid: {e}", root.display()))?;
        if !canonical.is_dir() {
            return Err(format!(
                "workspace root '{}' is not a directory",
                root.display()
            ));
        }
        Ok(Self { root: canonical })
    }
}

impl ToolHandler for WorkspaceReadHandler {
    fn name(&self) -> &str {
        "workspace.read"
    }

    fn validate(&self, request_payload: &Value) -> Result<Box<dyn Any + Send + Sync>, ToolError> {
        let args = request_payload
            .get("arguments")
            .and_then(|v| v.as_object())
            .ok_or_else(|| {
                ToolError::InvalidArguments("workspace.read requires arguments.path".into())
            })?;
        let raw_path = args.get("path").and_then(|v| v.as_str()).ok_or_else(|| {
            ToolError::InvalidArguments("workspace.read requires arguments.path".into())
        })?;
        let rel = validate_relative_path(raw_path, true)?;
        Ok(Box::new(rel))
    }

    fn execute<'a>(
        &'a self,
        prepared: Box<dyn Any + Send + Sync>,
        ctx: &'a ToolContext,
    ) -> BoxFuture<'a, Result<Value, ToolError>> {
        Box::pin(async move {
            let rel = *prepared.downcast::<PathBuf>().map_err(|_| {
                ToolError::InvalidArguments("internal workspace.read payload mismatch".into())
            })?;
            let canonical_root = resolve_tenant_root(&self.root, ctx.tenant_id)?;
            let candidate = canonical_root.join(&rel);
            let canonical_target = fs::canonicalize(&candidate)
                .map_err(|_| ToolError::InvalidArguments("workspace file not found".into()))?;
            if !canonical_target.starts_with(&canonical_root) {
                return Err(ToolError::InvalidArguments(
                    "path escapes workspace root".into(),
                ));
            }
            let file = open_nofollow_read(&canonical_target)?;
            let (content, bytes) = read_bounded_utf8(file)?;
            Ok(json!({
                "path": rel.to_string_lossy(),
                "bytes": bytes,
                "content": content,
            }))
        })
    }
}

struct WorkspaceWritePrepared {
    rel_path: PathBuf,
    content: String,
}

pub struct WorkspaceWriteHandler {
    root: PathBuf,
}

impl WorkspaceWriteHandler {
    pub fn new(root: PathBuf) -> Result<Self, String> {
        let canonical = fs::canonicalize(&root)
            .map_err(|e| format!("workspace root '{}' invalid: {e}", root.display()))?;
        if !canonical.is_dir() {
            return Err(format!(
                "workspace root '{}' is not a directory",
                root.display()
            ));
        }
        Ok(Self { root: canonical })
    }
}

impl ToolHandler for WorkspaceWriteHandler {
    fn name(&self) -> &str {
        "workspace.write"
    }

    fn validate(&self, request_payload: &Value) -> Result<Box<dyn Any + Send + Sync>, ToolError> {
        let args = request_payload
            .get("arguments")
            .and_then(|v| v.as_object())
            .ok_or_else(|| {
                ToolError::InvalidArguments(
                    "workspace.write requires arguments.path and arguments.content".into(),
                )
            })?;
        let raw_path = args.get("path").and_then(|v| v.as_str()).ok_or_else(|| {
            ToolError::InvalidArguments("workspace.write requires arguments.path".into())
        })?;
        let content = args
            .get("content")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                ToolError::InvalidArguments("workspace.write requires arguments.content".into())
            })?;
        if content.len() > MAX_WORKSPACE_FILE_BYTES {
            return Err(ToolError::InvalidArguments(format!(
                "workspace.write content exceeds limit of {MAX_WORKSPACE_FILE_BYTES} bytes"
            )));
        }
        let rel_path = validate_relative_path(raw_path, true)?;
        Ok(Box::new(WorkspaceWritePrepared {
            rel_path,
            content: content.to_string(),
        }))
    }

    fn execute<'a>(
        &'a self,
        prepared: Box<dyn Any + Send + Sync>,
        ctx: &'a ToolContext,
    ) -> BoxFuture<'a, Result<Value, ToolError>> {
        Box::pin(async move {
            let data = *prepared.downcast::<WorkspaceWritePrepared>().map_err(|_| {
                ToolError::InvalidArguments("internal workspace.write payload mismatch".into())
            })?;
            let canonical_root = resolve_tenant_root(&self.root, ctx.tenant_id)?;

            let file_name = data.rel_path.file_name().ok_or_else(|| {
                ToolError::InvalidArguments("workspace.write requires a file name".into())
            })?;
            let rel_parent = data.rel_path.parent().unwrap_or_else(|| Path::new(""));
            let parent_candidate = if rel_parent.as_os_str().is_empty() {
                canonical_root.clone()
            } else {
                canonical_root.join(rel_parent)
            };

            // Canonicalize existing parent directory and verify it stays inside workspace root.
            let canonical_parent = fs::canonicalize(&parent_candidate).map_err(|_| {
                ToolError::InvalidArguments(
                    "workspace.write parent directory does not exist".into(),
                )
            })?;
            if !canonical_parent.is_dir() || !canonical_parent.starts_with(&canonical_root) {
                return Err(ToolError::InvalidArguments(
                    "parent directory escapes workspace root".into(),
                ));
            }

            let target_path = canonical_parent.join(file_name);
            if let Ok(meta) = fs::symlink_metadata(&target_path) {
                if meta.file_type().is_symlink() {
                    return Err(ToolError::InvalidArguments(
                        "refusing to overwrite symlink".into(),
                    ));
                }
                if meta.is_dir() {
                    return Err(ToolError::InvalidArguments(
                        "target path is a directory".into(),
                    ));
                }
            }

            // Create temporary file in the same canonical parent directory with O_NOFOLLOW,
            // then atomically rename into place.
            let tmp_name = format!(".agw-tmp-{}", Uuid::new_v4().simple());
            let tmp_path = canonical_parent.join(tmp_name);
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            if UNIX_O_NOFOLLOW != 0 {
                opts.custom_flags(UNIX_O_NOFOLLOW);
            }
            let mut tmp_file = opts.open(&tmp_path).map_err(|e| {
                ToolError::InvalidArguments(format!("failed creating temp file: {e}"))
            })?;

            if let Err(e) = tmp_file
                .write_all(data.content.as_bytes())
                .and_then(|_| tmp_file.sync_all())
            {
                let _ = fs::remove_file(&tmp_path);
                return Err(ToolError::InvalidArguments(format!(
                    "failed writing temp file: {e}"
                )));
            }
            drop(tmp_file);

            // Re-verify target was not swapped to a symlink before atomic rename.
            if let Ok(meta) = fs::symlink_metadata(&target_path)
                && meta.file_type().is_symlink()
            {
                let _ = fs::remove_file(&tmp_path);
                return Err(ToolError::InvalidArguments(
                    "refusing to overwrite symlink".into(),
                ));
            }

            if let Err(e) = fs::rename(&tmp_path, &target_path) {
                let _ = fs::remove_file(&tmp_path);
                return Err(ToolError::InvalidArguments(format!(
                    "atomic rename failed: {e}"
                )));
            }

            Ok(json!({
                "path": data.rel_path.to_string_lossy(),
                "bytes_written": data.content.len(),
                "written": true,
            }))
        })
    }
}

pub struct VaultReadHandler {
    root: PathBuf,
}

impl VaultReadHandler {
    pub fn new(root: PathBuf) -> Result<Self, String> {
        let canonical = fs::canonicalize(&root)
            .map_err(|e| format!("vault root '{}' invalid: {e}", root.display()))?;
        if !canonical.is_dir() {
            return Err(format!(
                "vault root '{}' is not a directory",
                root.display()
            ));
        }
        Ok(Self { root: canonical })
    }
}

impl ToolHandler for VaultReadHandler {
    fn name(&self) -> &str {
        "vault.read"
    }

    fn validate(&self, request_payload: &Value) -> Result<Box<dyn Any + Send + Sync>, ToolError> {
        let args = request_payload
            .get("arguments")
            .and_then(|v| v.as_object())
            .ok_or_else(|| {
                ToolError::InvalidArguments("vault.read requires arguments.path".into())
            })?;
        let raw_path = args.get("path").and_then(|v| v.as_str()).ok_or_else(|| {
            ToolError::InvalidArguments("vault.read requires arguments.path".into())
        })?;
        let rel = validate_relative_path(raw_path, true)?;
        if contains_blocked_vault_segment(&rel) {
            return Err(ToolError::InvalidArguments(
                "access to .obsidian, .git, or .trash is blocked".into(),
            ));
        }
        Ok(Box::new(rel))
    }

    fn execute<'a>(
        &'a self,
        prepared: Box<dyn Any + Send + Sync>,
        ctx: &'a ToolContext,
    ) -> BoxFuture<'a, Result<Value, ToolError>> {
        Box::pin(async move {
            let rel = *prepared.downcast::<PathBuf>().map_err(|_| {
                ToolError::InvalidArguments("internal vault.read payload mismatch".into())
            })?;
            let canonical_root = resolve_tenant_root(&self.root, ctx.tenant_id)?;
            let candidate = canonical_root.join(&rel);
            let canonical_target = fs::canonicalize(&candidate)
                .map_err(|_| ToolError::InvalidArguments("vault file not found".into()))?;
            if !canonical_target.starts_with(&canonical_root) {
                return Err(ToolError::InvalidArguments(
                    "path escapes vault root".into(),
                ));
            }
            let canonical_rel = canonical_target
                .strip_prefix(&canonical_root)
                .map_err(|_| ToolError::InvalidArguments("path escapes vault root".into()))?;
            if contains_blocked_vault_segment(canonical_rel) {
                return Err(ToolError::InvalidArguments(
                    "access to .obsidian, .git, or .trash is blocked".into(),
                ));
            }
            let file = open_nofollow_read(&canonical_target)?;
            let (content, bytes) = read_bounded_utf8(file)?;
            Ok(json!({
                "path": rel.to_string_lossy(),
                "bytes": bytes,
                "content": content,
            }))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use crate::circuit_breaker::{CircuitBreaker, CircuitBreakerConfig};

    fn make_temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("agw-m2-{label}-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn test_ctx() -> ToolContext {
        ToolContext {
            tenant_id: Uuid::new_v4(),
            task_id: Uuid::new_v4(),
            execution_id: Uuid::new_v4(),
            fencing_token: 1,
            circuit_breaker: Arc::new(
                CircuitBreaker::new(CircuitBreakerConfig::default()).unwrap(),
            ),
        }
    }

    #[tokio::test]
    async fn workspace_read_and_write_enforce_jail_and_size_limit() {
        let root = make_temp_dir("ws");
        let outside = make_temp_dir("outside");
        let secret_file = outside.join("secret.txt");
        fs::write(&secret_file, "top-secret").unwrap();

        let writer = WorkspaceWriteHandler::new(root.clone()).unwrap();
        let reader = WorkspaceReadHandler::new(root.clone()).unwrap();
        let ctx = test_ctx();
        let tenant_dir = root.join(ctx.tenant_id.to_string());
        fs::create_dir_all(&tenant_dir).unwrap();

        // Normal atomic write + read succeeds
        let prep_w = writer
            .validate(&json!({ "arguments": { "path": "notes.md", "content": "hello muse" } }))
            .unwrap();
        let w_out = writer.execute(prep_w, &ctx).await.unwrap();
        assert_eq!(w_out["written"], true);
        assert_eq!(w_out["bytes_written"], 10);

        let prep_r = reader
            .validate(&json!({ "arguments": { "path": "notes.md" } }))
            .unwrap();
        let r_out = reader.execute(prep_r, &ctx).await.unwrap();
        assert_eq!(r_out["content"], "hello muse");

        // Cross-tenant isolation: Tenant B cannot read or overwrite Tenant A's file
        let ctx_b = test_ctx();
        let tenant_b_dir = root.join(ctx_b.tenant_id.to_string());
        fs::create_dir_all(&tenant_b_dir).unwrap();
        let prep_b_r = reader
            .validate(&json!({ "arguments": { "path": "notes.md" } }))
            .unwrap();
        assert!(matches!(
            reader.execute(prep_b_r, &ctx_b).await,
            Err(ToolError::InvalidArguments(_))
        ));
        let prep_b_w = writer
            .validate(&json!({ "arguments": { "path": "notes.md", "content": "tenant b data" } }))
            .unwrap();
        writer.execute(prep_b_w, &ctx_b).await.unwrap();
        assert_eq!(
            fs::read_to_string(tenant_dir.join("notes.md")).unwrap(),
            "hello muse"
        );
        assert_eq!(
            fs::read_to_string(tenant_b_dir.join("notes.md")).unwrap(),
            "tenant b data"
        );

        // Path traversal rejected
        assert!(matches!(
            reader.validate(&json!({ "arguments": { "path": "../outside/secret.txt" } })),
            Err(ToolError::InvalidArguments(_))
        ));
        assert!(matches!(
            writer.validate(&json!({ "arguments": { "path": "/etc/passwd", "content": "x" } })),
            Err(ToolError::InvalidArguments(_))
        ));

        // 256 KiB size limit enforced
        let oversized = "a".repeat(MAX_WORKSPACE_FILE_BYTES + 1);
        assert!(matches!(
            writer.validate(&json!({ "arguments": { "path": "big.txt", "content": oversized } })),
            Err(ToolError::InvalidArguments(_))
        ));

        // Symlink escape rejected on read and write (Unix)
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let link_path = tenant_dir.join("escape.txt");
            symlink(&secret_file, &link_path).unwrap();

            let prep_sym_r = reader
                .validate(&json!({ "arguments": { "path": "escape.txt" } }))
                .unwrap();
            assert!(matches!(
                reader.execute(prep_sym_r, &ctx).await,
                Err(ToolError::InvalidArguments(_))
            ));

            let prep_sym_w = writer
                .validate(&json!({ "arguments": { "path": "escape.txt", "content": "pwned" } }))
                .unwrap();
            assert!(matches!(
                writer.execute(prep_sym_w, &ctx).await,
                Err(ToolError::InvalidArguments(_))
            ));
            // Verify outside file was NOT modified
            assert_eq!(fs::read_to_string(&secret_file).unwrap(), "top-secret");

            // Verify open_nofollow_read directly rejects symlink
            assert!(open_nofollow_read(&link_path).is_err());
        }

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&outside);
    }

    #[tokio::test]
    async fn vault_read_blocks_obsidian_git_trash_and_symlink_bypass() {
        let vault = make_temp_dir("vault");
        let ctx = test_ctx();
        let tenant_vault = vault.join(ctx.tenant_id.to_string());
        fs::create_dir_all(tenant_vault.join(".obsidian")).unwrap();
        fs::create_dir_all(tenant_vault.join(".git")).unwrap();
        fs::create_dir_all(tenant_vault.join(".trash")).unwrap();
        fs::write(tenant_vault.join("note.md"), "# Public Note").unwrap();
        fs::write(tenant_vault.join(".obsidian/app.json"), "{}").unwrap();
        fs::write(tenant_vault.join(".git/config"), "[core]").unwrap();
        fs::write(tenant_vault.join(".trash/deleted.md"), "old").unwrap();

        let reader = VaultReadHandler::new(vault.clone()).unwrap();

        // Normal note succeeds
        let ok = reader
            .validate(&json!({ "arguments": { "path": "note.md" } }))
            .unwrap();
        let out = reader.execute(ok, &ctx).await.unwrap();
        assert_eq!(out["content"], "# Public Note");

        // Unprovisioned tenant fails closed
        let other_ctx = test_ctx();
        let other_req = reader
            .validate(&json!({ "arguments": { "path": "note.md" } }))
            .unwrap();
        assert!(matches!(
            reader.execute(other_req, &other_ctx).await,
            Err(ToolError::InvalidArguments(_))
        ));

        // Blocked directories and secret filenames rejected at validate time
        for blocked in [
            ".obsidian/app.json",
            ".git/config",
            ".trash/deleted.md",
            ".env",
            ".ssh/id_rsa",
        ] {
            assert!(matches!(
                reader.validate(&json!({ "arguments": { "path": blocked } })),
                Err(ToolError::InvalidArguments(_))
            ));
        }

        // Symlink inside vault pointing into .obsidian must ALSO be blocked after canonicalize
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(
                tenant_vault.join(".obsidian/app.json"),
                tenant_vault.join("sneaky.json"),
            )
            .unwrap();
            let prep = reader
                .validate(&json!({ "arguments": { "path": "sneaky.json" } }))
                .unwrap();
            assert!(matches!(
                reader.execute(prep, &ctx).await,
                Err(ToolError::InvalidArguments(_))
            ));
        }

        let _ = fs::remove_dir_all(&vault);
    }
}
