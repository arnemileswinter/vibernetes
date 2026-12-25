//! The node's log directory over HTTP: files as they are, directories as a list of
//! links. Nothing outside the directory is served, wherever a symbolic link points.

use std::fmt::Write as _;
use std::os::fd::OwnedFd;
use std::path::Path;

use bytes::BytesMut;
use http::header::{CONTENT_TYPE, LOCATION};
use http::{HeaderValue, Response, StatusCode};
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;

use super::server::{Body, STREAM_TASK, respond, text};
use crate::{supervision, sys};

const CHUNK_BYTES: usize = 64 * 1024;
/// Chunks of a file read ahead of the client.
const CHUNKS: usize = 2;
/// A directory is listed up to this many entries.
const MAX_ENTRIES: usize = 16 * 1024;

/// Answers a GET for `target`, the path below `root` as the request spelled it.
pub(super) async fn serve(root: &Path, target: &str) -> Response<Body> {
    let Some(decoded) = decode(target) else {
        return text(StatusCode::BAD_REQUEST, "invalid URL path\n");
    };
    if decoded.contains('\0') || decoded.split('/').any(|segment| segment == "..") {
        return text(StatusCode::BAD_REQUEST, "invalid URL path\n");
    }
    let path = root.join(decoded.trim_start_matches('/'));
    let Some((found, is_directory)) = find(root, &path).await else {
        return not_found();
    };
    if is_directory {
        if !decoded.ends_with('/') {
            let name = decoded.rsplit('/').next().filter(|name| !name.is_empty());
            return redirect(&format!("{}/", escape_path(name.unwrap_or("logs"))));
        }
        return list(found).await;
    }
    file(found, &path).await
}

fn not_found() -> Response<Body> {
    text(StatusCode::NOT_FOUND, "404 page not found\n")
}

fn redirect(location: &str) -> Response<Body> {
    let mut response = text(StatusCode::MOVED_PERMANENTLY, "");
    if let Ok(location) = HeaderValue::from_str(location) {
        response.headers_mut().insert(LOCATION, location);
    }
    response
}

/// Opens what `path` leads to with every symbolic link followed and tells whether it is a
/// directory; `None` when there is nothing or it lies outside `root`.
async fn find(root: &Path, path: &Path) -> Option<(OwnedFd, bool)> {
    let (root, path) = (root.to_owned(), path.to_owned());
    let found = tokio::task::spawn_blocking(move || {
        let found = sys::pin_inside(&root, &path)?;
        let is_directory = sys::is_directory(&found)?;
        Ok::<_, std::io::Error>((found, is_directory))
    });
    found.await.ok()?.ok()
}

async fn list(dir: OwnedFd) -> Response<Body> {
    let read = tokio::task::spawn_blocking(move || -> std::io::Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in std::fs::read_dir(sys::descriptor_path(&dir))?.take(MAX_ENTRIES) {
            let entry = entry?;
            let mut name = entry.file_name().to_string_lossy().into_owned();
            if entry.file_type()?.is_dir() {
                name.push('/');
            }
            names.push(name);
        }
        names.sort();
        Ok(names)
    });
    let Ok(Ok(names)) = read.await else {
        return text(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Error reading directory\n",
        );
    };
    let mut page = String::from(
        "<!doctype html>\n<meta name=\"viewport\" content=\"width=device-width\">\n<pre>\n",
    );
    for name in names {
        let _ = writeln!(
            page,
            "<a href=\"{}\">{}</a>",
            escape_path(&name),
            escape_html(&name)
        );
    }
    page.push_str("</pre>\n");
    respond(StatusCode::OK, "text/html; charset=utf-8", page)
}

async fn file(found: OwnedFd, path: &Path) -> Response<Body> {
    let Ok(Ok(file)) = tokio::task::spawn_blocking(move || sys::open_regular(&found)).await else {
        return not_found();
    };
    let mut file = tokio::fs::File::from_std(file);
    let packed = path
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| {
            matches!(extension, "gz" | "xz" | "zst" | "bz2" | "tar" | "journal")
        });
    let (chunks, body) = mpsc::channel(CHUNKS);
    let detail = format!("file {}", path.display());
    supervision::spawn_watched(STREAM_TASK, detail, async move {
        loop {
            let mut chunk = BytesMut::with_capacity(CHUNK_BYTES);
            match file.read_buf(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {
                    if chunks.send(chunk.freeze()).await.is_err() {
                        return;
                    }
                }
            }
        }
    });
    let mut response = Response::new(Body::Chunks(body));
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static(if packed {
            "application/octet-stream"
        } else {
            "text/plain; charset=utf-8"
        }),
    );
    response
}

/// Undoes the percent encoding of a URL path; `None` when it is not valid.
fn decode(path: &str) -> Option<String> {
    let mut out = Vec::with_capacity(path.len());
    let mut bytes = path.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let digits = [bytes.next()?, bytes.next()?];
            let digits = std::str::from_utf8(&digits).ok()?;
            out.push(u8::from_str_radix(digits, 16).ok()?);
        } else {
            out.push(byte);
        }
    }
    String::from_utf8(out).ok()
}

fn escape_path(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for byte in name.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}

fn escape_html(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for c in name.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&#34;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_and_names_are_decoded_and_escaped() {
        assert_eq!(decode("/a%20b/c+d").as_deref(), Some("/a b/c+d"));
        assert_eq!(decode("/a%2"), None);
        assert_eq!(decode("/%ff"), None);
        assert_eq!(escape_path("a b/"), "a%20b/");
        assert_eq!(escape_html("<a&b>"), "&lt;a&amp;b&gt;");
    }
}
