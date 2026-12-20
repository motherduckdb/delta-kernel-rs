//! Restricts the addresses that the default engine connects to.
//!
//! An application that reads tables on behalf of untrusted users can use this to keep the engine
//! away from its own network, e.g. a cloud metadata endpoint reached through a user-chosen
//! endpoint URL, a redirect, or a presigned file URL in the table's log.

use std::error::Error;
use std::fmt;
use std::net::IpAddr;
use std::panic::{RefUnwindSafe, UnwindSafe};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use delta_kernel::object_store::client::{
    HttpClient, HttpConnector, HttpError, HttpErrorKind, HttpRequest, HttpResponse, HttpService,
};
use delta_kernel::object_store::{ClientConfigKey, ClientOptions};
use delta_kernel::{KernelError, KernelResult};

/// Returns why a connection to the address is refused, or `None` if it is allowed.
pub type ConnectFilter =
    Arc<dyn Fn(IpAddr) -> Option<String> + Send + Sync + UnwindSafe + RefUnwindSafe>;

const MAX_REDIRECTS: usize = 10;

#[derive(Debug)]
struct ConnectRefused(String);

impl fmt::Display for ConnectRefused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Error for ConnectRefused {}

/// The IP address a URL's host is, as reqwest sees it. reqwest never asks the resolver about such
/// a host, so it has to be checked separately. Parsing with `url` recognizes the same forms that
/// reqwest connects to, including ones like `2852039166` or `0xa9.0xfe.0xa9.0xfe`.
fn literal_ip(url: &url::Url) -> Option<IpAddr> {
    match url.host()? {
        url::Host::Ipv4(ip) => Some(IpAddr::V4(ip)),
        url::Host::Ipv6(ip) => Some(IpAddr::V6(ip)),
        url::Host::Domain(_) => None,
    }
}

fn check_url(filter: &ConnectFilter, url: &url::Url) -> Result<(), ConnectRefused> {
    match literal_ip(url).and_then(|ip| filter(ip)) {
        Some(reason) => Err(ConnectRefused(reason)),
        None => Ok(()),
    }
}

/// The refusal in an error's source chain, if a refusal caused it
fn find_refusal<'a>(err: &'a (dyn Error + 'static)) -> Option<&'a ConnectRefused> {
    let mut source = Some(err);
    while let Some(current) = source {
        if let Some(refused) = current.downcast_ref::<ConnectRefused>() {
            return Some(refused);
        }
        source = current.source();
    }
    None
}

struct FilteringResolver(ConnectFilter);

impl reqwest::dns::Resolve for FilteringResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let filter = self.0.clone();
        let host = name.as_str().to_string();
        Box::pin(async move {
            let mut refused = None;
            let allowed: Vec<_> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|address| match filter(address.ip()) {
                    None => true,
                    Some(reason) => {
                        refused.get_or_insert(reason);
                        false
                    }
                })
                .collect();
            match refused {
                Some(reason) if allowed.is_empty() => Err(Box::new(ConnectRefused(reason)) as _),
                _ => Ok(Box::new(allowed.into_iter()) as reqwest::dns::Addrs),
            }
        })
    }
}

/// Makes every connection of the client go through `filter`: host names are checked on the
/// addresses they resolve to, redirects to IP addresses before they are followed. A request to a
/// URL whose host is an IP address still has to be checked with [`check_url`] by the caller.
/// Proxies are not used, since the filter would only see the proxy's address.
fn filtered_client(
    filter: &ConnectFilter,
    builder: reqwest::ClientBuilder,
) -> reqwest::Result<reqwest::Client> {
    let redirect_filter = filter.clone();
    builder
        .dns_resolver(Arc::new(FilteringResolver(filter.clone())))
        .redirect(reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() >= MAX_REDIRECTS {
                return attempt.error("too many redirects");
            }
            match check_url(&redirect_filter, attempt.url()) {
                Ok(()) => attempt.follow(),
                Err(refused) => attempt.error(refused),
            }
        }))
        .no_proxy()
        .build()
}

/// An [`HttpConnector`] whose clients connect only to the addresses that a [`ConnectFilter`]
/// allows.
///
/// It builds the reqwest client like object_store's own connector does from the options that can
/// be set as strings, which are the only ones a store built from a URL and options can have.
/// Proxy options are refused, since the filter would only see the proxy's address.
#[derive(Clone)]
pub struct FilteringConnector {
    filter: ConnectFilter,
}

impl FilteringConnector {
    pub fn new(filter: ConnectFilter) -> Self {
        Self { filter }
    }
}

impl fmt::Debug for FilteringConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FilteringConnector")
    }
}

fn client_error(source: impl Into<Box<dyn Error + Send + Sync>>) -> delta_kernel::object_store::Error {
    delta_kernel::object_store::Error::Generic {
        store: "FilteringConnector",
        source: source.into(),
    }
}

impl HttpConnector for FilteringConnector {
    fn connect(&self, options: &ClientOptions) -> delta_kernel::object_store::Result<HttpClient> {
        let value = |key| options.get_config_value(&key);
        // Parsed as object_store parses booleans
        let flag = |key| -> delta_kernel::object_store::Result<bool> {
            match value(key).map(|v| v.to_ascii_lowercase()).as_deref() {
                None | Some("0" | "false" | "off" | "no" | "n") => Ok(false),
                Some("1" | "true" | "on" | "yes" | "y") => Ok(true),
                Some(other) => Err(client_error(format!("failed to parse \"{other}\" as boolean"))),
            }
        };
        let duration = |key| -> delta_kernel::object_store::Result<Option<Duration>> {
            value(key)
                .map(|v| humantime::parse_duration(&v).map_err(client_error))
                .transpose()
        };

        if value(ClientConfigKey::ProxyUrl).is_some() {
            return Err(client_error(
                "a proxy cannot be used when connections are filtered",
            ));
        }

        let mut builder = reqwest::ClientBuilder::new()
            .no_gzip()
            .no_brotli()
            .no_zstd()
            .no_deflate()
            .https_only(!flag(ClientConfigKey::AllowHttp)?);
        if let Some(user_agent) = value(ClientConfigKey::UserAgent) {
            builder = builder.user_agent(user_agent);
        }
        if let Some(timeout) = duration(ClientConfigKey::Timeout)? {
            builder = builder.timeout(timeout);
        }
        if let Some(timeout) = duration(ClientConfigKey::ConnectTimeout)? {
            builder = builder.connect_timeout(timeout);
        }
        if let Some(timeout) = duration(ClientConfigKey::ReadTimeout)? {
            builder = builder.read_timeout(timeout);
        }
        if let Some(timeout) = duration(ClientConfigKey::PoolIdleTimeout)? {
            builder = builder.pool_idle_timeout(timeout);
        }
        if let Some(max) = value(ClientConfigKey::PoolMaxIdlePerHost) {
            builder = builder.pool_max_idle_per_host(max.parse().map_err(client_error)?);
        }
        if let Some(interval) = duration(ClientConfigKey::Http2KeepAliveInterval)? {
            builder = builder.http2_keep_alive_interval(interval);
        }
        if let Some(timeout) = duration(ClientConfigKey::Http2KeepAliveTimeout)? {
            builder = builder.http2_keep_alive_timeout(timeout);
        }
        if flag(ClientConfigKey::Http2KeepAliveWhileIdle)? {
            builder = builder.http2_keep_alive_while_idle(true);
        }
        if let Some(size) = value(ClientConfigKey::Http2MaxFrameSize) {
            builder = builder.http2_max_frame_size(Some(size.parse().map_err(client_error)?));
        }
        if flag(ClientConfigKey::Http1Only)? {
            builder = builder.http1_only();
        }
        if flag(ClientConfigKey::Http2Only)? {
            builder = builder.http2_prior_knowledge();
        }
        if flag(ClientConfigKey::NoSystemCertificates)? {
            builder = builder.tls_certs_only(std::iter::empty());
        }
        if flag(ClientConfigKey::AllowInvalidCertificates)? {
            builder = builder.danger_accept_invalid_certs(true);
        }

        Ok(HttpClient::new(FilteringService {
            client: filtered_client(&self.filter, builder).map_err(client_error)?,
            filter: self.filter.clone(),
        }))
    }
}

struct FilteringService {
    client: reqwest::Client,
    filter: ConnectFilter,
}

impl fmt::Debug for FilteringService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FilteringService")
    }
}

fn refusal(refused: ConnectRefused) -> HttpError {
    // Not retried: a refusal is final, while object_store retries connect errors (which is what
    // reqwest reports a refused resolution as) with backoff for minutes.
    HttpError::new(HttpErrorKind::Unknown, refused)
}

#[async_trait]
impl HttpService for FilteringService {
    async fn call(&self, req: HttpRequest) -> Result<HttpResponse, HttpError> {
        if let Ok(url) = url::Url::parse(&req.uri().to_string()) {
            check_url(&self.filter, &url).map_err(refusal)?;
        }
        self.client.call(req).await.map_err(|err| match find_refusal(&err) {
            Some(refused) => refusal(ConnectRefused(refused.0.clone())),
            None => err,
        })
    }
}

/// The client for files given as presigned URLs, which are read without the object store
#[derive(Clone, Default)]
pub(crate) struct PresignedClient {
    client: reqwest::Client,
    filter: Option<ConnectFilter>,
}

impl fmt::Debug for PresignedClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PresignedClient")
    }
}

impl PresignedClient {
    pub(crate) fn new(filter: Option<ConnectFilter>) -> KernelResult<Self> {
        let client = match &filter {
            Some(filter) => filtered_client(filter, reqwest::ClientBuilder::new())?,
            None => reqwest::Client::new(),
        };
        Ok(Self { client, filter })
    }

    pub(crate) async fn get(&self, url: &url::Url) -> KernelResult<reqwest::Response> {
        if let Some(filter) = &self.filter {
            check_url(filter, url).map_err(|refused| KernelError::generic(refused.0))?;
        }
        self.client.get(url.clone()).send().await.map_err(|err| {
            match find_refusal(&err) {
                Some(refused) => KernelError::generic(refused.0.clone()),
                None => err.into(),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refuse_loopback() -> ConnectFilter {
        Arc::new(|ip: IpAddr| {
            ip.is_loopback()
                .then(|| format!("Connecting to {ip} is not allowed"))
        })
    }

    fn request(url: &str) -> HttpRequest {
        let mut req = HttpRequest::new(bytes::Bytes::new().into());
        *req.uri_mut() = url.parse().unwrap();
        req
    }

    fn connect(filter: ConnectFilter) -> HttpClient {
        FilteringConnector::new(filter)
            .connect(&ClientOptions::new().with_allow_http(true))
            .unwrap()
    }

    #[tokio::test]
    async fn refuses_ip_literals() {
        let client = connect(refuse_loopback());
        for url in [
            "http://127.0.0.1:1/x",
            "http://[::1]:1/x",
            "http://2130706433:1/x",
            "http://0x7f.1:1/x",
        ] {
            let err = client.execute(request(url)).await.unwrap_err();
            assert_eq!(err.kind(), HttpErrorKind::Unknown, "{url}");
            assert!(err.to_string().contains("is not allowed"), "{url}: {err}");
        }
    }

    #[tokio::test]
    async fn refuses_names_of_refused_addresses_without_retrying() {
        let err = connect(refuse_loopback())
            .execute(request("http://localhost:1/x"))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), HttpErrorKind::Unknown);
        assert!(err.to_string().contains("is not allowed"), "{err}");
    }

    #[tokio::test]
    async fn refuses_redirects_to_refused_addresses() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buffer = [0; 1024];
            let _ = socket.read(&mut buffer).await.unwrap();
            let response = "HTTP/1.1 302 Found\r\nLocation: http://10.0.0.1/\r\ncontent-length: 0\r\n\r\n";
            socket.write_all(response.as_bytes()).await.unwrap();
        });
        let refuse_private: ConnectFilter = Arc::new(|ip: IpAddr| match ip {
            IpAddr::V4(v4) if v4.is_private() => Some(format!("Connecting to {ip} is not allowed")),
            _ => None,
        });
        let err = connect(refuse_private)
            .execute(request(&format!("http://127.0.0.1:{port}/x")))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), HttpErrorKind::Unknown);
        assert!(err.to_string().contains("10.0.0.1 is not allowed"), "{err}");
    }

    #[tokio::test]
    async fn parses_booleans_like_object_store() {
        let client = FilteringConnector::new(Arc::new(|_| None))
            .connect(&ClientOptions::new().with_config(ClientConfigKey::AllowHttp, "ON"))
            .unwrap();
        // An HTTPS-only client would refuse the URL before connecting
        let err = client.execute(request("http://127.0.0.1:1/x")).await.unwrap_err();
        assert_eq!(err.kind(), HttpErrorKind::Connect, "{err}");

        let err = FilteringConnector::new(Arc::new(|_| None))
            .connect(&ClientOptions::new().with_config(ClientConfigKey::AllowHttp, "maybe"))
            .unwrap_err();
        assert!(err.to_string().contains("as boolean"), "{err}");
    }

    #[test]
    fn refuses_proxies() {
        let err = FilteringConnector::new(refuse_loopback())
            .connect(&ClientOptions::new().with_proxy_url("http://proxy:3128"))
            .unwrap_err();
        assert!(err.to_string().contains("proxy"), "{err}");
    }

    #[tokio::test]
    async fn presigned_reads_are_filtered() {
        let client = PresignedClient::new(Some(refuse_loopback())).unwrap();
        for url in ["http://127.0.0.1:1/x?sig=1", "http://localhost:1/x?sig=1"] {
            let err = client.get(&url.parse().unwrap()).await.unwrap_err();
            assert!(err.to_string().contains("is not allowed"), "{url}: {err}");
        }
    }
}
