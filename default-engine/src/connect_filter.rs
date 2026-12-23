//! Object stores that only connect to certain addresses, for applications that read tables on behalf
//! of untrusted users.

use std::collections::HashMap;
use std::error::Error;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use delta_kernel::object_store::aws::AmazonS3Builder;
use delta_kernel::object_store::azure::MicrosoftAzureBuilder;
use delta_kernel::object_store::client::{
    HttpClient, HttpConnector, HttpError, HttpErrorKind, HttpRequest, HttpResponse, HttpService,
};
use delta_kernel::object_store::gcp::GoogleCloudStorageBuilder;
use delta_kernel::object_store::http::HttpBuilder;
use delta_kernel::object_store::{
    self, ClientConfigKey, ClientOptions, ObjectStore, ObjectStoreScheme,
};
use delta_kernel::{KernelError, KernelResult};
use url::{Host, Position, Url};

/// Returns whether connecting to the address is allowed.
#[derive(Clone)]
pub struct ConnectFilter(pub Arc<dyn Fn(IpAddr) -> bool + Send + Sync>);

impl std::fmt::Debug for ConnectFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ConnectFilter")
    }
}

#[derive(Debug)]
struct ConnectRefused;

impl std::fmt::Display for ConnectRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Connecting to this address is not allowed")
    }
}

impl Error for ConnectRefused {}

/// reqwest only asks the resolver about names, so hosts that are IP addresses are checked here.
fn check_ip_host(filter: &ConnectFilter, url: &Url) -> Result<(), ConnectRefused> {
    let allowed = match url.host() {
        Some(Host::Ipv4(ip)) => (filter.0)(ip.into()),
        Some(Host::Ipv6(ip)) => (filter.0)(ip.into()),
        _ => true,
    };
    allowed.then_some(()).ok_or(ConnectRefused)
}

struct FilteringResolver(ConnectFilter);

impl reqwest::dns::Resolve for FilteringResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let filter = self.0.clone();
        Box::pin(async move {
            let mut addresses: Vec<_> =
                tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
            addresses.retain(|address| (filter.0)(address.ip()));
            if addresses.is_empty() {
                return Err(ConnectRefused.into());
            }
            Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

#[derive(Debug)]
struct FilteringConnector(ConnectFilter);

impl HttpConnector for FilteringConnector {
    /// Of the client options only `allow_http` is supported. The timeouts are object_store's
    /// defaults.
    fn connect(&self, options: &ClientOptions) -> object_store::Result<HttpClient> {
        let allow_http = options.get_config_value(&ClientConfigKey::AllowHttp);
        let filter = self.0.clone();
        let client = reqwest::Client::builder()
            .https_only(allow_http.as_deref() != Some("true"))
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(5))
            // The filter would only see the proxy's address
            .no_proxy()
            .dns_resolver(Arc::new(FilteringResolver(self.0.clone())))
            .redirect(reqwest::redirect::Policy::custom(move |attempt| {
                if attempt.previous().len() > 10 {
                    return attempt.error("too many redirects");
                }
                match check_ip_host(&filter, attempt.url()) {
                    Ok(()) => attempt.follow(),
                    Err(refused) => attempt.error(refused),
                }
            }))
            .build()
            .map_err(|source| object_store::Error::Generic {
                store: "FilteringConnector",
                source: source.into(),
            })?;
        Ok(HttpClient::new(FilteringClient {
            client,
            filter: self.0.clone(),
        }))
    }
}

#[derive(Debug)]
struct FilteringClient {
    client: reqwest::Client,
    filter: ConnectFilter,
}

#[async_trait]
impl HttpService for FilteringClient {
    async fn call(&self, req: HttpRequest) -> Result<HttpResponse, HttpError> {
        // object_store retries connection errors for minutes, but not unknown ones
        let refused = || HttpError::new(HttpErrorKind::Unknown, ConnectRefused);
        let url = Url::parse(&req.uri().to_string())
            .map_err(|err| HttpError::new(HttpErrorKind::Request, err))?;
        check_ip_host(&self.filter, &url).map_err(|_| refused())?;
        self.client.call(req).await.map_err(|err| {
            let mut cause: Option<&(dyn Error + 'static)> = Some(&err);
            while let Some(current) = cause {
                if current.is::<ConnectRefused>() {
                    return refused();
                }
                cause = current.source();
            }
            err
        })
    }
}

/// Like [`object_store::parse_url_opts`], which has no way to pass a connector.
pub fn filtered_store(
    url: &Url,
    options: HashMap<String, String>,
    filter: ConnectFilter,
) -> KernelResult<Arc<dyn ObjectStore>> {
    macro_rules! build {
        ($builder:ty, $url:expr) => {{
            let mut builder = <$builder>::new()
                .with_url($url)
                .with_http_connector(FilteringConnector(filter));
            for (key, value) in options {
                if let Ok(key) = key.to_ascii_lowercase().parse() {
                    builder = builder.with_config(key, value);
                }
            }
            Arc::new(builder.build()?)
        }};
    }
    use ObjectStoreScheme::*;
    let (scheme, _) = ObjectStoreScheme::parse(url).map_err(object_store::Error::from)?;
    Ok(match scheme {
        Local | Memory => Arc::new(object_store::parse_url_opts(url, options)?.0),
        AmazonS3 => build!(AmazonS3Builder, url.as_str()),
        GoogleCloudStorage => build!(GoogleCloudStorageBuilder, url.as_str()),
        MicrosoftAzure => build!(MicrosoftAzureBuilder, url.as_str()),
        Http => build!(HttpBuilder, &url[..Position::BeforePath]),
        // Its store would connect without the filter
        _ => {
            return Err(KernelError::generic(
                "Can't filter connections for this URL",
            ))
        }
    })
}
