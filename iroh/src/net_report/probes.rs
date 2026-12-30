//! The relay probes.
//!
//! All the probes try and establish the latency to the relay servers.  Preferably the QAD
//! probes work and we also learn about our public IP addresses and ports.  But fallback
//! probes for HTTPS exist as well.

use std::{collections::BTreeSet, fmt, sync::Arc};

use iroh_base::RelayUrl;
use iroh_relay::{RelayConfig, RelayMap};
use n0_future::time::Duration;

use crate::net_report::Report;

/// The retransmit interval used.
const DEFAULT_INITIAL_RETRANSMIT: Duration = Duration::from_millis(100);

/// The delay before starting HTTPS probes.
const HTTPS_OFFSET: Duration = Duration::from_millis(200);

/// The protocol used to time an endpoint's latency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, derive_more::Display)]
#[repr(u8)]
#[cfg_attr(not(feature = "unstable-net-report"), allow(unreachable_pub))]
#[non_exhaustive]
pub enum Probe {
    /// HTTPS
    Https,
    /// QUIC Address Discovery Ipv4
    #[cfg(not(wasm_browser))]
    QadIpv4,
    /// QUIC Address Discovery Ipv6
    #[cfg(not(wasm_browser))]
    QadIpv6,
}

/// A probe set is a sequence of similar [`Probe`]s with delays between them.
///
/// The probes are to the same Relayer and of the same [`Probe`] but will have different
/// delays.  The delays are effectively retries, though they do not wait for the previous
/// probe to be finished.  The first successful probe will cancel all other probes in the
/// set.
///
/// This is a lot of type-safety by convention.  It would be so much nicer to have this
/// compile-time checked but that introduces a giant mess of generics and traits and
/// associated exploding types.
///
/// A [`ProbeSet`] implements [`IntoIterator`] similar to how [`Vec`] does.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ProbeSet {
    /// The [`Probe`] all the probes in this set have.
    proto: Probe,
    /// The data in the set.
    probes: Vec<(Duration, Arc<RelayConfig>)>,
}

impl ProbeSet {
    fn new(proto: Probe) -> Self {
        Self {
            probes: Vec::new(),
            proto,
        }
    }

    pub(super) fn proto(&self) -> Probe {
        self.proto
    }

    fn push(&mut self, delay: Duration, endpoint: Arc<RelayConfig>) {
        self.probes.push((delay, endpoint));
    }

    fn is_empty(&self) -> bool {
        self.probes.is_empty()
    }

    pub(super) fn params(&self) -> impl Iterator<Item = &(Duration, Arc<RelayConfig>)> {
        self.probes.iter()
    }
}

/// A probe plan.
///
/// A probe plan contains a number of [`ProbeSet`]s containing probes to be executed.
/// Generally the first probe of of a set which completes aborts the remaining probes of a
/// set.  Sometimes a failing probe can also abort the remaining probes of a set.
///
/// The [`reportgen`] actor will also abort all the remaining [`ProbeSet`]s once it has
/// sufficient information for a report.
///
/// [`reportgen`]: crate::net_report::reportgen
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct ProbePlan {
    set: BTreeSet<ProbeSet>,
}

impl ProbePlan {
    /// Creates an initial probe plan
    pub(super) fn initial(relay_map: &RelayMap, protocols: &BTreeSet<Probe>) -> Self {
        let mut plan = Self::default();
        for relay in relay_map.relays::<Vec<_>>() {
            plan.add_if_enabled(protocols, Self::https_probes(relay));
        }
        plan
    }

    /// Creates a follow up probe plan using a previous net_report report.
    ///
    /// An incremental report measures a relay by QAD only if the last report did, because
    /// the QAD connection stays open between reports. Each other relay gets the HTTPS
    /// probes: it has no QAD port, or its QAD failed, and without the HTTPS probes this
    /// report would have no latency for it.
    pub(super) fn with_last_report(
        relay_map: &RelayMap,
        last_report: &Report,
        protocols: &BTreeSet<Probe>,
    ) -> Self {
        let mut plan = Self::default();
        for relay in relay_map.relays::<Vec<_>>() {
            if !last_report.relay_latency.has_qad(&relay.url) {
                plan.add_if_enabled(protocols, Self::https_probes(relay));
            }
        }
        plan
    }

    /// Creates a probe plan with the HTTPS probes of the given relays only. A report uses it for
    /// the relays whose QAD failed in that report.
    pub(super) fn https_for(
        relay_map: &RelayMap,
        urls: &[RelayUrl],
        protocols: &BTreeSet<Probe>,
    ) -> Self {
        let mut plan = Self::default();
        for relay in relay_map.relays::<Vec<_>>() {
            if urls.contains(&relay.url) {
                plan.add_if_enabled(protocols, Self::https_probes(relay));
            }
        }
        plan
    }

    fn https_probes(relay: Arc<RelayConfig>) -> ProbeSet {
        let mut https_probes = ProbeSet::new(Probe::Https);
        for attempt in 0u32..3 {
            let delay = HTTPS_OFFSET + DEFAULT_INITIAL_RETRANSMIT * attempt;
            https_probes.push(delay, relay.clone());
        }
        https_probes
    }

    /// Returns an iterator over the [`ProbeSet`]s in this plan.
    pub(super) fn iter(&self) -> impl Iterator<Item = &ProbeSet> {
        self.set.iter()
    }

    /// Adds a [`ProbeSet`] if it contains probes and the protocol indicated in
    /// the [`ProbeSet] matches a protocol in our set of [`Probe`]s.
    fn add_if_enabled(&mut self, protocols: &BTreeSet<Probe>, set: ProbeSet) {
        if !set.is_empty() && protocols.contains(&set.proto) {
            self.set.insert(set);
        }
    }
}

impl fmt::Display for ProbePlan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "ProbePlan {{")?;
        for probe_set in self.set.iter() {
            writeln!(f, r#"    ProbeSet("{}") {{"#, probe_set.proto)?;
            for (delay, endpoint) in probe_set.probes.iter() {
                writeln!(f, "        {delay:?} to {endpoint},")?;
            }
            writeln!(f, "    }}")?;
        }
        writeln!(f, "}}")
    }
}

impl FromIterator<ProbeSet> for ProbePlan {
    fn from_iter<T: IntoIterator<Item = ProbeSet>>(iter: T) -> Self {
        Self {
            set: iter.into_iter().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use pretty_assertions::assert_eq;

    use super::*;
    use crate::net_report::test_utils;

    /// Shorthand which declares a new ProbeSet.
    ///
    /// `$kind`: The `Probe`.
    /// `$endpoint`: Expression which will be an `Arc<RelayConfig>`.
    /// `$delays`: A `Vec` of the delays for this probe.
    macro_rules! probeset {
        (proto: Probe::$kind:ident, relay: $endpoint:expr, delays: $delays:expr,) => {
            ProbeSet {
                proto: Probe::$kind,
                probes: $delays.iter().map(|delay| (*delay, $endpoint)).collect(),
            }
        };
    }

    fn default_protocols() -> BTreeSet<Probe> {
        BTreeSet::from([Probe::QadIpv4, Probe::QadIpv6, Probe::Https])
    }

    #[tokio::test]
    async fn test_initial_probeplan() {
        let (_servers, relay_map) = test_utils::relay_map(2).await;
        let relay_1 = &relay_map.relays::<Vec<_>>()[0];
        let relay_2 = &relay_map.relays::<Vec<_>>()[1];
        let plan = ProbePlan::initial(&relay_map, &default_protocols());

        let expected_plan: ProbePlan = [
            probeset! {
                proto: Probe::Https,
                relay: relay_1.clone(),
                delays: [
                    Duration::from_millis(200),
                    Duration::from_millis(300),
                    Duration::from_millis(400)
                ],
            },
            probeset! {
                proto: Probe::Https,
                relay: relay_2.clone(),
                delays: [
                    Duration::from_millis(200),
                    Duration::from_millis(300),
                    Duration::from_millis(400)
                ],
            },
        ]
        .into_iter()
        .collect();

        println!("expected:");
        println!("{expected_plan}");
        println!("actual:");
        println!("{plan}");
        // The readable error:
        assert_eq!(plan.to_string(), expected_plan.to_string());
        // Just in case there's a bug in the Display impl:
        assert_eq!(plan, expected_plan);
    }

    #[tokio::test]
    async fn test_initial_probeplan_some_protocols() {
        let (_servers, relay_map) = test_utils::relay_map(2).await;
        let relay_1 = &relay_map.relays::<Vec<_>>()[0];
        let relay_2 = &relay_map.relays::<Vec<_>>()[1];
        let plan = ProbePlan::initial(&relay_map, &BTreeSet::from([Probe::Https]));

        let expected_plan: ProbePlan = [
            probeset! {
                proto: Probe::Https,
                relay: relay_1.clone(),
                delays: [Duration::from_millis(200),
                         Duration::from_millis(300),
                         Duration::from_millis(400)],
            },
            probeset! {
                proto: Probe::Https,
                relay: relay_2.clone(),
                delays: [Duration::from_millis(200),
                         Duration::from_millis(300),
                         Duration::from_millis(400)],
            },
        ]
        .into_iter()
        .collect();

        println!("expected:");
        println!("{expected_plan}");
        println!("actual:");
        println!("{plan}");
        // The readable error:
        assert_eq!(plan.to_string(), expected_plan.to_string());
        // Just in case there's a bug in the Display impl:
        assert_eq!(plan, expected_plan);
    }

    #[test]
    fn test_with_last_report_probes_relay_without_qad() {
        let url: iroh_base::RelayUrl = "https://no-qad.example".parse().unwrap();
        let relay_map = RelayMap::from(RelayConfig::new(url.clone(), None));
        let relay = relay_map.relays::<Vec<_>>()[0].clone();
        let mut last_report = Report::default();
        last_report
            .relay_latency
            .update_relay(url, Duration::from_millis(10), Probe::Https);

        let plan = ProbePlan::with_last_report(&relay_map, &last_report, &default_protocols());

        let expected_plan: ProbePlan = [probeset! {
            proto: Probe::Https,
            relay: relay.clone(),
            delays: [Duration::from_millis(200),
                     Duration::from_millis(300),
                     Duration::from_millis(400)],
        }]
        .into_iter()
        .collect();
        assert_eq!(plan.to_string(), expected_plan.to_string());
        assert_eq!(plan, expected_plan);
    }

    #[test]
    fn test_with_last_report_probes_only_relays_without_qad_latency() {
        let qad_url: iroh_base::RelayUrl = "https://qad.example".parse().unwrap();
        let https_url: iroh_base::RelayUrl = "https://https-only.example".parse().unwrap();
        let relay_map = RelayMap::from_iter([
            RelayConfig::new(
                qad_url.clone(),
                Some(iroh_relay::RelayQuicConfig::default()),
            ),
            RelayConfig::new(
                https_url.clone(),
                Some(iroh_relay::RelayQuicConfig::default()),
            ),
        ]);
        let https_relay = relay_map
            .relays::<Vec<_>>()
            .into_iter()
            .find(|relay| relay.url == https_url)
            .unwrap();
        let mut last_report = Report::default();
        last_report
            .relay_latency
            .update_relay(qad_url, Duration::from_millis(10), Probe::QadIpv4);
        last_report
            .relay_latency
            .update_relay(https_url, Duration::from_millis(10), Probe::Https);

        let plan = ProbePlan::with_last_report(&relay_map, &last_report, &default_protocols());

        let expected_plan: ProbePlan = [probeset! {
            proto: Probe::Https,
            relay: https_relay.clone(),
            delays: [Duration::from_millis(200),
                     Duration::from_millis(300),
                     Duration::from_millis(400)],
        }]
        .into_iter()
        .collect();
        assert_eq!(plan.to_string(), expected_plan.to_string());
        assert_eq!(plan, expected_plan);
    }
}
