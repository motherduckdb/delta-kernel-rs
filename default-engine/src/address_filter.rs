//! Object stores that don't connect to certain networks, for applications that read tables on behalf
//! of untrusted users.

use std::collections::HashMap;
use std::error::Error;
use std::net::{AddrParseError, IpAddr, Ipv4Addr};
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
use ipnet::IpNet;
use url::{Host, Position, Url};

/// The options of [`crate::storage::store_from_url_opts`] with the networks that the store must not
/// connect to, and the exceptions to that. Both are comma-separated CIDRs or single addresses.
pub const BLOCKED_NETWORKS: &str = "blocked_networks";
pub const ALLOWED_NETWORKS: &str = "allowed_networks";

/// Refuses the blocked networks, except where they overlap with the allowed ones.
#[derive(Clone, Debug)]
struct AddressFilter {
    blocked: Arc<[IpNet]>,
    allowed: Arc<[IpNet]>,
}

impl AddressFilter {
    fn allows(&self, ip: IpAddr) -> bool {
        let ip = embedded_ipv4(ip.to_canonical());
        // An allowed IPv6 network such as ::/0 covers the IPv4 addresses as IPv4-mapped ones
        let mapped = match ip {
            IpAddr::V4(ip) => ip.to_ipv6_mapped().into(),
            IpAddr::V6(_) => ip,
        };
        self.allowed
            .iter()
            .any(|network| network.contains(&ip) || network.contains(&mapped))
            || !self.blocked.iter().any(|network| network.contains(&ip))
    }
}

fn parse_networks(networks: &str) -> Result<Arc<[IpNet]>, AddrParseError> {
    let networks = networks.split(',').map(str::trim);
    networks
        .filter(|network| !network.is_empty())
        .map(|network| {
            network
                .parse()
                .or_else(|_| network.parse::<IpAddr>().map(IpNet::from))
        })
        .collect()
}

/// NAT64 (64:ff9b::/96) and 6to4 (2002::/16) addresses stand for the IPv4 address inside them.
fn embedded_ipv4(ip: IpAddr) -> IpAddr {
    let IpAddr::V6(v6) = ip else { return ip };
    let ipv4 = |high: u16, low: u16| Ipv4Addr::from((u32::from(high) << 16) | u32::from(low));
    match v6.segments() {
        [0x64, 0xff9b, 0, 0, 0, 0, high, low] | [0x2002, high, low, ..] => ipv4(high, low).into(),
        _ => ip,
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
fn check_ip_host(filter: &AddressFilter, url: &Url) -> Result<(), ConnectRefused> {
    let allowed = match url.host() {
        Some(Host::Ipv4(ip)) => filter.allows(ip.into()),
        Some(Host::Ipv6(ip)) => filter.allows(ip.into()),
        _ => true,
    };
    allowed.then_some(()).ok_or(ConnectRefused)
}

struct FilteringResolver(AddressFilter);

impl reqwest::dns::Resolve for FilteringResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let filter = self.0.clone();
        Box::pin(async move {
            let mut addresses: Vec<_> =
                tokio::net::lookup_host((name.as_str(), 0)).await?.collect();
            addresses.retain(|address| filter.allows(address.ip()));
            if addresses.is_empty() {
                return Err(ConnectRefused.into());
            }
            Ok(Box::new(addresses.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

#[derive(Debug)]
struct FilteringConnector(AddressFilter);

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
    filter: AddressFilter,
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
pub(crate) fn filtered_store(
    url: &Url,
    options: HashMap<String, String>,
) -> KernelResult<Arc<dyn ObjectStore>> {
    let networks = |key| parse_networks(options.get(key).map_or("", String::as_str));
    let filter = AddressFilter {
        blocked: networks(BLOCKED_NETWORKS).map_err(KernelError::generic_err)?,
        allowed: networks(ALLOWED_NETWORKS).map_err(KernelError::generic_err)?,
    };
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
        _ => return Err(KernelError::generic("Can't filter addresses for this URL")),
    })
}
