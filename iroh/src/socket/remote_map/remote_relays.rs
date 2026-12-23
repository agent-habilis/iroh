//! The relays that an address of a remote can name.

use std::sync::Arc;

use iroh_base::RelayUrl;
use url::Url;

/// The relays that an address of a remote can name, fixed when the endpoint is bound.
///
/// The default has no list, and then an address can name each relay.
#[derive(Debug, Clone, Default)]
pub(crate) struct RemoteRelays(Option<Arc<[(Url, RelayUrl)]>>);

impl RemoteRelays {
    /// Only the relays of `relays`.
    pub(crate) fn only(relays: impl IntoIterator<Item = RelayUrl>) -> Self {
        let relays = relays.into_iter().map(|relay| (normal_form(&relay), relay));
        Self(Some(relays.collect()))
    }

    /// The relay that `named` is, or `None` when an address cannot name it.
    ///
    /// The result is the URL of the list, so 1 relay has 1 URL here, however an address spells it.
    pub(super) fn find(&self, named: &RelayUrl) -> Option<RelayUrl> {
        let Some(relays) = &self.0 else {
            return Some(named.clone());
        };
        let normal = normal_form(named);
        let found = relays.iter().find(|(relay, _)| *relay == normal);
        found.map(|(_, relay)| relay.clone())
    }
}

/// `url` with no dot at the end of its host and no slash at the end of its path. [`Url`] itself
/// already writes the scheme and the host in lower case and leaves the default port out.
fn normal_form(url: &Url) -> Url {
    let mut normal = url.clone();
    if let Some(host) = url.host_str().and_then(|host| host.strip_suffix('.')) {
        normal.set_host(Some(host)).ok();
    }
    normal.set_path(url.path().trim_end_matches('/'));
    normal
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(text: &str) -> RelayUrl {
        text.parse().expect("a relay URL")
    }

    #[test]
    fn test_a_relay_of_the_list_is_found_in_each_spelling() {
        let relays =
            RemoteRelays::only([url("https://relay.example/"), url("http://[::1]:3340/a")]);
        for (named, found) in [
            ("https://relay.example/", Some("https://relay.example/")),
            ("https://relay.example", Some("https://relay.example/")),
            ("HTTPS://Relay.Example/", Some("https://relay.example/")),
            ("https://relay.example./", Some("https://relay.example/")),
            ("https://relay.example:443/", Some("https://relay.example/")),
            ("https://relay.example.:443", Some("https://relay.example/")),
            ("http://[::1]:3340/a/", Some("http://[::1]:3340/a")),
            ("http://relay.example/", None),
            ("https://relay.example:444/", None),
            ("https://relay.example/a", None),
            ("https://relay.example/?a", None),
            ("https://a@relay.example/", None),
            ("https://a.relay.example/", None),
            ("http://[::1]:3340/", None),
        ] {
            assert_eq!(relays.find(&url(named)), found.map(url), "{named}");
        }
    }

    #[test]
    fn test_an_address_names_each_relay_with_no_list_and_none_with_an_empty_one() {
        let named = url("https://relay.example./");
        assert_eq!(RemoteRelays::default().find(&named), Some(named.clone()));
        assert_eq!(RemoteRelays::only([]).find(&named), None);
    }
}
