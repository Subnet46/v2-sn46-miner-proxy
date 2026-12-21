//! Posts `watch`'s messages to an ntfy topic (`https://ntfy.sh/<topic>` or any ntfy server).
//! Whoever holds the topic URL reads the alerts, so the URL and the optional access token
//! (`SN46_NTFY_TOKEN`) are secrets: they never appear in `Debug`, in errors or on stdout (but for
//! the one subscribe line of `--new-topic`), and a server's refusal text is dropped: errors carry
//! the status code only.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use bytes::Bytes;
use http_body_util::Full;
use hyper::Request;

use crate::alert::Message;
use crate::control::{CALL_TIMEOUT, Http};

/// The longest topic URL taken.
pub const URL_BYTES_MAX: usize = 2048;
/// The longest token taken.
pub const TOKEN_BYTES_MAX: usize = 512;
/// The random characters in a topic `--new-topic` makes: 132 bits.
pub const TOPIC_CHARS: usize = 22;
/// Where `--new-topic` makes its topic.
pub const NEW_TOPIC_BASE: &str = "https://ntfy.sh/sn46-";
/// The wait before the one retry of a failed post.
pub const RETRY_DELAY: std::time::Duration = std::time::Duration::from_secs(2);
/// The URL-safe alphabet of a topic, 64 characters: a byte's low 6 bits pick one.
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

#[derive(Debug, thiserror::Error)]
pub enum NtfyError {
    #[error("the ntfy URL is not a topic URL (https://<server>/<topic>)")]
    NotTopic,
    #[error("the ntfy URL must be https (http only for localhost)")]
    NotHttps,
    #[error("the ntfy URL must not carry credentials; set SN46_NTFY_TOKEN instead")]
    Credentials,
    #[error("SN46_NTFY_TOKEN is not a printable token of at most 512 characters")]
    Token,
    #[error(
        "no ntfy topic: pass --ntfy <url>, set SN46_NTFY_URL, or make one with \
         `sn46-miner watch --new-topic`"
    )]
    NoTopic,
    #[error("the saved ntfy topic cannot be read or written: {0}")]
    Saved(std::io::Error),
    #[error("the message cannot be made into a request")]
    Message,
    #[error("the ntfy server could not be reached")]
    Unreachable,
    #[error("the ntfy server answered {status}")]
    Refused { status: u16 },
    #[error("TLS: {0}")]
    Tls(#[from] rustls::Error),
}

/// A checked topic URL. `Debug` hides it.
#[derive(Clone, PartialEq, Eq)]
pub struct TopicUrl(String);

impl std::fmt::Debug for TopicUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TopicUrl(..)")
    }
}

impl TopicUrl {
    /// `https://<server>/<topic>`; `http` only for `localhost` and `127.0.0.1` (tests).
    pub fn parse(text: &str) -> Result<Self, NtfyError> {
        let text = text.trim();
        if text.len() > URL_BYTES_MAX || text.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(NtfyError::NotTopic);
        }
        let uri: hyper::Uri = text.parse().map_err(|_| NtfyError::NotTopic)?;
        let authority = uri.authority().ok_or(NtfyError::NotTopic)?;
        if authority.as_str().contains('@') {
            return Err(NtfyError::Credentials);
        }
        let local = matches!(authority.host(), "localhost" | "127.0.0.1");
        match uri.scheme_str() {
            Some("https") => {}
            Some("http") if local => {}
            _ => return Err(NtfyError::NotHttps),
        }
        if uri.path().trim_matches('/').is_empty() {
            return Err(NtfyError::NotTopic);
        }
        Ok(Self(text.to_owned()))
    }

    /// The URL itself, for `--new-topic`'s one subscribe line only.
    pub fn reveal(&self) -> &str {
        &self.0
    }
}

/// The topic `--new-topic` makes from `random` bytes.
pub fn new_topic(random: &[u8; TOPIC_CHARS]) -> TopicUrl {
    let mut url = String::from(NEW_TOPIC_BASE);
    url.extend(
        random.iter().filter_map(|b| ALPHABET.get(usize::from(b & 63))).map(|&c| char::from(c)),
    );
    debug_assert!(url.len() == NEW_TOPIC_BASE.len().saturating_add(TOPIC_CHARS));
    TopicUrl(url)
}

/// A new topic from `/dev/urandom`.
pub fn random_topic() -> Result<TopicUrl, NtfyError> {
    use std::io::Read;
    let mut random = [0u8; TOPIC_CHARS];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut random))
        .map_err(NtfyError::Saved)?;
    Ok(new_topic(&random))
}

/// An access token for the topic. `Debug` hides it.
pub struct Token(String);

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Token(..)")
    }
}

impl Token {
    /// `SN46_NTFY_TOKEN`'s value; empty is no token.
    pub fn parse(text: &str) -> Result<Option<Self>, NtfyError> {
        let text = text.trim();
        if text.is_empty() {
            return Ok(None);
        }
        if text.len() > TOKEN_BYTES_MAX || !text.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(NtfyError::Token);
        }
        Ok(Some(Self(text.to_owned())))
    }
}

/// Where the topic is saved: `$XDG_CONFIG_HOME/sn46-miner/ntfy.url`, else
/// `$HOME/.config/sn46-miner/ntfy.url` (an empty or relative `XDG_CONFIG_HOME` is ignored).
pub fn saved_path(xdg_config_home: Option<&OsStr>, home: Option<&OsStr>) -> Option<PathBuf> {
    let xdg = xdg_config_home.map(Path::new).filter(|p| p.is_absolute());
    let config = match xdg {
        Some(xdg) => xdg.to_path_buf(),
        None => Path::new(home.filter(|h| !h.is_empty())?).join(".config"),
    };
    Some(config.join("sn46-miner").join("ntfy.url"))
}

/// Saves `url` at `path`, readable by the owner only (mode 600).
pub fn save(path: &Path, url: &TopicUrl) -> Result<(), NtfyError> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(NtfyError::Saved)?;
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(NtfyError::Saved)?;
    // `mode` applies to a new file only; an older one is narrowed too.
    file.set_permissions(std::fs::Permissions::from_mode(0o600)).map_err(NtfyError::Saved)?;
    writeln!(file, "{}", url.0).map_err(NtfyError::Saved)
}

/// The topic saved at `path`; none saved is [`NtfyError::NoTopic`].
pub fn load(path: &Path) -> Result<TopicUrl, NtfyError> {
    let size = match std::fs::metadata(path) {
        Ok(meta) => meta.len(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(NtfyError::NoTopic),
        Err(e) => return Err(NtfyError::Saved(e)),
    };
    if size > u64::try_from(URL_BYTES_MAX).unwrap_or(u64::MAX).saturating_add(64) {
        return Err(NtfyError::NotTopic);
    }
    TopicUrl::parse(&std::fs::read_to_string(path).map_err(NtfyError::Saved)?)
}

/// An ntfy topic to post to.
pub struct Ntfy {
    url: TopicUrl,
    token: Option<Token>,
    http: Http,
}

impl std::fmt::Debug for Ntfy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ntfy").field("token", &self.token.is_some()).finish_non_exhaustive()
    }
}

impl Ntfy {
    pub fn new(url: TopicUrl, token: Option<Token>) -> Result<Self, NtfyError> {
        Ok(Self { url, token, http: Http::new(CALL_TIMEOUT)? })
    }

    /// Posts `message`, and once more after [`RETRY_DELAY`] if that failed. Answers the
    /// server's status.
    pub async fn post(&self, message: &Message) -> Result<u16, NtfyError> {
        match self.post_once(message).await {
            Ok(status) => Ok(status),
            Err(_) => {
                tokio::time::sleep(RETRY_DELAY).await;
                self.post_once(message).await
            }
        }
    }

    async fn post_once(&self, message: &Message) -> Result<u16, NtfyError> {
        debug_assert!((1..=5).contains(&message.priority));
        let mut request = Request::builder()
            .method("POST")
            .uri(self.url.0.as_str())
            .header("content-type", "text/plain; charset=utf-8")
            .header("title", message.title.as_str())
            .header("priority", message.priority.to_string())
            .header("tags", message.tag);
        if let Some(token) = &self.token {
            request = request.header("authorization", format!("Bearer {}", token.0));
        }
        let request = request
            .body(Full::new(Bytes::from(message.body.clone())))
            .map_err(|_| NtfyError::Message)?;
        // The status alone: a 2xx whose body then stalls or is cut was published.
        let status = self.http.status(request).await.map_err(|_| NtfyError::Unreachable)?;
        if (200..300).contains(&status) { Ok(status) } else { Err(NtfyError::Refused { status }) }
    }
}
