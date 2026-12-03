use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use serde_json::{json, Value};

#[derive(Debug)]
pub enum FsError {
    Outside(String),
    NotFound,
    Invalid(String),
    Io(String),
}

/// Run `fs/read_text_file` or `fs/write_text_file`. `root` is the canonical
/// session directory. The returned value is the JSON-RPC `result` object.
pub fn perform(method: &str, params: &Value, root: &Path) -> Result<Value, FsError> {
    let requested = params
        .get("path")
        .and_then(|v| v.as_str())
        .ok_or_else(|| FsError::Invalid("path is required".into()))?;
    if requested.contains('\0') {
        return Err(FsError::Invalid("path contains NUL".into()));
    }
    let full = confine(root, Path::new(requested)).map_err(|err| match err {
        ConfineError::Outside => FsError::Outside(requested.to_string()),
        ConfineError::Io(msg) => FsError::Io(msg),
    })?;
    match method {
        "fs/read_text_file" => read_file(&full, params),
        "fs/write_text_file" => {
            let content = params
                .get("content")
                .and_then(|v| v.as_str())
                .ok_or_else(|| FsError::Invalid("content is required".into()))?;
            write_file(&full, content)?;
            Ok(json!({}))
        }
        other => Err(FsError::Invalid(format!("unsupported fs method {other}"))),
    }
}

fn read_file(path: &Path, params: &Value) -> Result<Value, FsError> {
    if !path.is_file() {
        return Err(FsError::NotFound);
    }
    let raw = fs::read(path).map_err(|err| FsError::Io(err.to_string()))?;
    let text = String::from_utf8(raw).map_err(|_| FsError::Invalid("file is not utf-8".into()))?;
    let line = params.get("line").and_then(|v| v.as_u64());
    let limit = params.get("limit").and_then(|v| v.as_u64());
    let content = if line.is_none() && limit.is_none() {
        text
    } else {
        slice_lines(&text, line.unwrap_or(1), limit)
    };
    Ok(json!({ "content": content }))
}

fn slice_lines(text: &str, line: u64, limit: Option<u64>) -> String {
    let start = line.saturating_sub(1) as usize;
    let mut out = String::new();
    let mut remaining = limit;
    for piece in text.split_inclusive('\n').skip(start) {
        if let Some(left) = remaining.as_mut() {
            if *left == 0 {
                break;
            }
            *left -= 1;
        }
        out.push_str(piece);
    }
    out
}

fn write_file(path: &Path, content: &str) -> Result<(), FsError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| FsError::Io(err.to_string()))?;
    }
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Don't follow a symlink planted at the final path component.
        const O_NOFOLLOW: i32 = 0x20000;
        options.custom_flags(O_NOFOLLOW);
    }
    let mut file = options.open(path).map_err(|err| {
        // Linux ELOOP is 40. Opening with O_NOFOLLOW returns it when the
        // final component is a symlink.
        if err.raw_os_error() == Some(40) || err.raw_os_error() == Some(62) {
            FsError::Outside(path.display().to_string())
        } else {
            FsError::Io(err.to_string())
        }
    })?;
    file.write_all(content.as_bytes())
        .map_err(|err| FsError::Io(err.to_string()))?;
    Ok(())
}

#[derive(Debug)]
pub(crate) enum ConfineError {
    Outside,
    Io(String),
}

/// Resolve `requested` and require the result to stay inside `root`.
pub fn confine(root: &Path, requested: &Path) -> Result<PathBuf, ConfineError> {
    let root_canon = fs::canonicalize(root).map_err(|err| ConfineError::Io(err.to_string()))?;
    let candidate = if requested.is_absolute() {
        requested.to_path_buf()
    } else {
        root_canon.join(requested)
    };
    let lexical = normalize(&candidate);
    if !is_inside(&root_canon, &lexical) {
        return Err(ConfineError::Outside);
    }
    if lexical.exists() || lexical.symlink_metadata().is_ok() {
        let canon = fs::canonicalize(&lexical).map_err(|err| ConfineError::Io(err.to_string()))?;
        if !is_inside(&root_canon, &canon) {
            return Err(ConfineError::Outside);
        }
        return Ok(canon);
    }
    let mut parent = lexical.parent().ok_or(ConfineError::Outside)?.to_path_buf();
    let mut missing = vec![lexical
        .file_name()
        .ok_or(ConfineError::Outside)?
        .to_os_string()];
    while !parent.exists() {
        let name = parent
            .file_name()
            .ok_or(ConfineError::Outside)?
            .to_os_string();
        missing.push(name);
        parent = parent.parent().ok_or(ConfineError::Outside)?.to_path_buf();
    }
    let parent_canon =
        fs::canonicalize(&parent).map_err(|err| ConfineError::Io(err.to_string()))?;
    if !is_inside(&root_canon, &parent_canon) {
        return Err(ConfineError::Outside);
    }
    let mut full = parent_canon;
    for part in missing.iter().rev() {
        full.push(part);
    }
    if !is_inside(&root_canon, &normalize(&full)) {
        return Err(ConfineError::Outside);
    }
    Ok(full)
}

fn is_inside(root: &Path, path: &Path) -> bool {
    comparable(path).starts_with(comparable(root))
}

/// Windows canonical paths carry the `\\?\` verbatim prefix and are
/// case-insensitive. Strip the prefix and fold case so a canonical root and a
/// caller-supplied absolute path compare on equal terms.
#[cfg(windows)]
fn comparable(path: &Path) -> PathBuf {
    let text = path.as_os_str().to_string_lossy();
    let text = match text.strip_prefix(r"\\?\UNC\") {
        Some(rest) => format!(r"\\{rest}"),
        None => match text.strip_prefix(r"\\?\") {
            Some(rest) => rest.to_string(),
            None => text.into_owned(),
        },
    };
    PathBuf::from(text.to_lowercase())
}

#[cfg(not(windows))]
fn comparable(path: &Path) -> PathBuf {
    path.to_path_buf()
}

fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{confine, perform};
    use serde_json::json;
    use std::fs;

    #[test]
    fn refuses_paths_outside_the_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir(&root).unwrap();
        let outside = dir.path().join("outside.txt");
        let err = confine(&root, &outside).unwrap_err();
        assert!(matches!(err, super::ConfineError::Outside));
        let dotted = root.join("..").join("outside.txt");
        assert!(confine(&root, &dotted).is_err());
        let sibling = dir.path().join("root-evil").join("x");
        fs::create_dir_all(sibling.parent().unwrap()).unwrap();
        assert!(confine(&root, &sibling).is_err());
    }

    #[test]
    fn writes_and_reads_inside_the_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir(&root).unwrap();
        let path = root.join("notes.txt");
        let write = perform(
            "fs/write_text_file",
            &json!({"path": path, "content": "one\ntwo\nthree\n"}),
            &root,
        )
        .unwrap();
        assert_eq!(write, json!({}));
        let read = perform(
            "fs/read_text_file",
            &json!({"path": path, "line": 2, "limit": 1}),
            &root,
        )
        .unwrap();
        assert_eq!(read["content"], "two\n");
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_that_escapes_the_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        fs::create_dir(&root).unwrap();
        let outside = dir.path().join("secret.txt");
        fs::write(&outside, "nope").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        let err = perform(
            "fs/read_text_file",
            &json!({"path": root.join("link")}),
            &root,
        )
        .unwrap_err();
        assert!(matches!(err, super::FsError::Outside(_)));
        let err = perform(
            "fs/write_text_file",
            &json!({"path": root.join("link"), "content": "pwn"}),
            &root,
        )
        .unwrap_err();
        assert!(matches!(err, super::FsError::Outside(_)));
        assert_eq!(fs::read_to_string(&outside).unwrap(), "nope");
    }
}
