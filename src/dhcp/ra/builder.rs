//! Build ICMPv6 Router Advertisement messages
//!
//! Implements the RFC 4861 / RFC 6980 / RFC 8106 / RFC 4191 / RFC 8781 /
//! RFC 8910 encoding rules and RFC 4861 router timing constants,
//! cross-checked against radvd 2.21.
//! The IPv6 and link-layer headers (and ICMPv6 checksum) are added by the
//! kernel via AF_INET6/SOCK_RAW + IPV6_CHECKSUM + IPV6_PKTINFO.

use crate::config::RaConfig;
use anyhow::{bail, Result};
use rand::Rng;
use std::net::Ipv6Addr;
use std::time::Duration;
use tracing::warn;

// ─── RFC 4861 §6.2.4 / radvd defaults.h router constants ─────────────────────
pub const MAX_INITIAL_RTR_ADVERT_INTERVAL: f64 = 16.0;
pub const MAX_INITIAL_RTR_ADVERTISEMENTS: u32 = 3;
pub const MIN_DELAY_BETWEEN_RAS: f64 = 3.0;
pub const MAX_RA_DELAY_SECONDS: f64 = 0.5;
pub const MIN_MAX_RTR_ADV_INTERVAL: f64 = 4.0;
pub const MAX_MAX_RTR_ADV_INTERVAL: f64 = 65535.0;
pub const MIN_MIN_RTR_ADV_INTERVAL: f64 = 3.0;

// radvd defaults.h bounds (P1)
pub const MAX_ADV_LINK_MTU: u32 = 131072;
pub const MIN_ADV_LINK_MTU: u32 = 1280;
pub const MAX_ADV_REACHABLE_TIME: u32 = 3_600_000;
pub const MAX_ADV_RETRANSMIT_TIME: u32 = 3_600_000;
pub const MIN_ADV_CUR_HOP_LIMIT: u8 = 2;
pub const MIN_ADV_VALID_LIFETIME: u32 = 7200; // RFC 4862 §5.5.3

// RA option types (radvd defaults.h / RFCs)
pub const ND_OPT_ROUTE_INFORMATION: u8 = 24; // RFC 4191
pub const ND_OPT_DNSSL_INFORMATION: u8 = 31; // RFC 8106
pub const ND_OPT_CAPTIVE_PORTAL: u8 = 37;    // RFC 8910
pub const ND_OPT_PREF64: u8 = 38;            // RFC 8781
/// RFC 8781 Scaled Lifetime is 13 bits in units of 8 seconds.
pub const MAX_PREF64_LIFETIME: u32 = 8191 * 8;

/// Resolve (MinRtrAdvInterval, MaxRtrAdvInterval) in seconds.
///
/// radvd defaults: Max = 600, Min = 0.33 * Max; RFC 4861 requires
/// 4 <= Max <= 65535 and 3 <= Min <= 0.75 * Max.
pub fn ra_intervals(max_interval: u32, min_override: Option<u32>) -> (f64, f64) {
    let max = (max_interval as f64).clamp(MIN_MAX_RTR_ADV_INTERVAL, MAX_MAX_RTR_ADV_INTERVAL);
    let requested = min_override.map(|v| v as f64).unwrap_or(0.33 * max);
    let min = requested.clamp(MIN_MIN_RTR_ADV_INTERVAL, 0.75 * max);
    (min, max)
}

/// Uniform random value in [min, max], matching radvd's rand_between().
pub fn rand_between(min: f64, max: f64) -> f64 {
    if max <= min {
        return min;
    }
    rand::thread_rng().gen_range(min..=max)
}

/// RFC 4861 §6.2.6: random delay in [0, MAX_RA_DELAY_SECONDS] before replying.
pub fn random_ra_delay() -> f64 {
    rand_between(0.0, MAX_RA_DELAY_SECONDS)
}

/// Compute the maximum total option bytes per RA message from the effective
/// RA MTU (RFC 6980 §2: RAs must not be fragmented).
///
/// Matches radvd device-linux.c: min(AdvRAMTU, max(link_mtu, 1280))
/// minus IPv6 (40) + RA header (16).
pub fn max_ra_option_size(link_mtu: u32, adv_ra_mtu: Option<u32>) -> usize {
    let effective = adv_ra_mtu
        .unwrap_or(link_mtu)
        .min(link_mtu)
        .max(MIN_ADV_LINK_MTU) as usize;
    effective.saturating_sub(40 + 16).max(8)
}

/// Effective AdvRDNSSLifetime / AdvDNSSLLifetime: radvd defaults to
/// 3 * MaxRtrAdvInterval (RFC 8106 recommends at least 3 * MaxRtrAdvInterval).
pub fn effective_dns_lifetime(cfg: &RaConfig, max_interval: f64) -> u32 {
    cfg.dns_lifetime
        .unwrap_or((3.0 * max_interval).round() as u32)
}

pub fn effective_dnssl_lifetime(cfg: &RaConfig, max_interval: f64) -> u32 {
    cfg.dnssl_lifetime
        .unwrap_or((3.0 * max_interval).round() as u32)
}

/// RFC 1035 §3.1 domain name encoding for DNSSL (no compression).
pub fn encode_dnssl_domain_names(suffixes: &[String]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for suffix in suffixes {
        let name = suffix.trim_end_matches('.');
        if name.is_empty() {
            bail!("DNSSL suffix must not be empty");
        }
        if name.len() > 253 {
            bail!("DNSSL suffix '{}' exceeds 253 bytes", suffix);
        }
        for label in name.split('.') {
            if label.is_empty() || label.len() > 63 {
                bail!("DNSSL suffix '{}' has invalid label '{}'", suffix, label);
            }
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0); // terminating root label
    }
    Ok(out)
}

/// Validate RA parameters against RFC 4861 / radvd interface.c:210-288.
/// Returns the resolved (min_interval, max_interval).
pub fn validate_ra_config(cfg: &RaConfig, link_mtu: u32) -> Result<(f64, f64)> {
    let (min, max) = ra_intervals(cfg.interval, cfg.min_interval);
    if cfg.interval as f64 != max {
        warn!(
            "RA interval {} adjusted to {}s (RFC 4861 requires {}..={})",
            cfg.interval, max, MIN_MAX_RTR_ADV_INTERVAL, MAX_MAX_RTR_ADV_INTERVAL
        );
    }
    if let Some(requested) = cfg.min_interval {
        if (requested as f64) != min {
            warn!("RA min-interval {} adjusted to {:.1}s", requested, min);
        }
    }

    if cfg.router_lifetime != 0 && (cfg.router_lifetime as f64) < max {
        warn!(
            "RA router-lifetime {}s < MaxRtrAdvInterval {:.1}s (RFC 4861); using {:.0}s",
            cfg.router_lifetime, max, max
        );
    }
    if cfg.cur_hop_limit < MIN_ADV_CUR_HOP_LIMIT {
        bail!("RA cur-hop-limit {} must be >= {}", cfg.cur_hop_limit, MIN_ADV_CUR_HOP_LIMIT);
    }
    if cfg.reachable_time > MAX_ADV_REACHABLE_TIME {
        bail!("RA reachable-time {} must be <= {}", cfg.reachable_time, MAX_ADV_REACHABLE_TIME);
    }
    if cfg.retrans_timer > MAX_ADV_RETRANSMIT_TIME {
        bail!("RA retrans-timer {} must be <= {}", cfg.retrans_timer, MAX_ADV_RETRANSMIT_TIME);
    }
    if let Some(mtu) = cfg.link_mtu {
        if mtu < MIN_ADV_LINK_MTU || mtu > MAX_ADV_LINK_MTU || mtu > link_mtu {
            bail!(
                "RA link-mtu {} must be between {} and {} (and <= interface MTU {})",
                mtu, MIN_ADV_LINK_MTU, MAX_ADV_LINK_MTU, link_mtu
            );
        }
    }
    if let Some(ra_mtu) = cfg.ra_mtu {
        if ra_mtu < MIN_ADV_LINK_MTU || ra_mtu > MAX_ADV_LINK_MTU || ra_mtu > link_mtu {
            bail!(
                "RA ra-mtu {} must be between {} and {} (and <= interface MTU {})",
                ra_mtu, MIN_ADV_LINK_MTU, MAX_ADV_LINK_MTU, link_mtu
            );
        }
    }
    if cfg.prefix.preferred_lifetime > cfg.prefix.valid_lifetime {
        bail!(
            "RA prefix preferred-lifetime {} must be <= valid-lifetime {}",
            cfg.prefix.preferred_lifetime, cfg.prefix.valid_lifetime
        );
    }
    if cfg.rdnss.len() > 127 {
        warn!("RA rdnss has {} addresses, truncating to 127", cfg.rdnss.len());
    }
    let dns_lifetime = effective_dns_lifetime(cfg, max);
    if !cfg.rdnss.is_empty() && dns_lifetime != u32::MAX && (dns_lifetime as f64) < 3.0 * max {
        warn!(
            "RA dns-lifetime {}s < 3 * MaxRtrAdvInterval ({:.0}s); RFC 8106 recommends at least 3x",
            dns_lifetime, 3.0 * max
        );
    }
    let dnssl_lifetime = effective_dnssl_lifetime(cfg, max);
    if !cfg.dnssl.is_empty() && dnssl_lifetime != u32::MAX && (dnssl_lifetime as f64) < 3.0 * max {
        warn!(
            "RA dnssl-lifetime {}s < 3 * MaxRtrAdvInterval ({:.0}s); RFC 8106 recommends at least 3x",
            dnssl_lifetime, 3.0 * max
        );
    }
    if !cfg.dnssl.is_empty() {
        let encoded = encode_dnssl_domain_names(&cfg.dnssl)?;
        if (8 + encoded.len() + 7) / 8 > 255 {
            bail!("RA dnssl options exceed the maximum 255 8-octet units");
        }
    }
    for route in &cfg.routes {
        if route.prefix_len > 128 {
            bail!("RA route prefix-len {} must be <= 128", route.prefix_len);
        }
        if !matches!(route.preference.as_str(), "low" | "medium" | "high") {
            bail!("RA route preference '{}' must be low/medium/high", route.preference);
        }
    }
    for p64 in &cfg.nat64_prefixes {
        if !matches!(p64.prefix_len, 32 | 40 | 48 | 56 | 64 | 96) {
            bail!(
                "RA nat64-prefix length {} invalid (RFC 6052 allows 32/40/48/56/64/96)",
                p64.prefix_len
            );
        }
        // Host bits beyond prefix_len must be zero (RFC 8781 §4.1)
        let prefix_bytes = nat64_prefix_bytes(&p64.prefix, p64.prefix_len);
        let expected = &p64.prefix.octets()[..12];
        if prefix_bytes != expected {
            bail!("RA nat64-prefix {} has non-zero bits beyond /{}", p64.prefix, p64.prefix_len);
        }
        if p64.lifetime > MAX_PREF64_LIFETIME {
            bail!(
                "RA nat64-prefix lifetime {} exceeds RFC 8781 maximum {}s",
                p64.lifetime, MAX_PREF64_LIFETIME
            );
        }
    }
    if let Some(url) = &cfg.captive_portal {
        if url.len() > 253 {
            bail!("RA captive-portal URL must be <= 253 bytes (got {})", url.len());
        }
    }
    Ok((min, max))
}

/// Router preference values (RFC 4191), encoded in bits 4:3 of the
/// RA flags byte (header) and Route Information flags byte.
#[derive(Debug, Clone, Copy, Default)]
pub enum Preference { Low = 0x18, #[default] Medium = 0x00, High = 0x08 }

impl Preference {
    pub fn from_str(s: &str) -> Self {
        match s {
            "low"  => Self::Low,
            "high" => Self::High,
            _      => Self::Medium,
        }
    }
}

/// A single Prefix Information option (RFC 4861 §4.6.2).
#[derive(Debug, Clone)]
pub struct PrefixInfo {
    pub prefix: Ipv6Addr,
    pub prefix_len: u8,
    pub on_link: bool,
    pub autonomous: bool,
    pub valid_lifetime: u32,
    pub preferred_lifetime: u32,
}

/// Route Information option (RFC 4191 §4.1).
#[derive(Debug, Clone)]
pub struct RouteInfo {
    pub prefix: Ipv6Addr,
    pub prefix_len: u8,
    pub preference: Preference,
    pub lifetime: u32,
    pub remove_on_exit: bool,
}

/// NAT64 Pref64 option (RFC 8781 §4.1).
#[derive(Debug, Clone)]
pub struct Nat64PrefixInfo {
    pub prefix: Ipv6Addr,
    pub prefix_len: u8,
    pub lifetime: u32,
}

#[derive(Debug, Clone, Default)]
pub struct RaParams {
    pub src_mac:         [u8; 6],     // for SLLAO option only
    pub prefixes:        Vec<PrefixInfo>,
    pub rdnss:           Vec<Ipv6Addr>,
    pub dns_lifetime:    u32,
    pub dnssl:           Vec<String>,
    pub dnssl_lifetime:  u32,
    pub routes:          Vec<RouteInfo>,
    pub nat64_prefixes:  Vec<Nat64PrefixInfo>,
    pub captive_portal:  Option<String>,
    pub router_lifetime: u16,         // 0 = not a default router
    pub managed:         bool,        // M flag
    pub other:           bool,        // O flag
    pub preference:      Preference,
    pub cur_hop_limit:   u8,
    pub reachable_time:  u32,
    pub retrans_timer:   u32,
    pub link_mtu:        Option<u32>,
    /// radvd cease_adv: final RA / shutdown; enables Flush* / Remove* flags
    pub cease_adv:       bool,
    pub flush_rdnss_on_exit: bool,
    pub flush_dnssl_on_exit: bool,
}

/// Build one or more ICMPv6 RA messages whose options fit in `max_option_size`
/// (RFC 6980: no IPv6 fragmentation of RAs).
///
/// Each message carries a full RA header followed by a subset of the options.
/// Checksum bytes are left as 0x0000; the kernel fills them via IPV6_CHECKSUM.
/// Mirrors radvd send.c:940-1005.
pub fn build_ra_messages(p: &RaParams, max_option_size: usize) -> Vec<Vec<u8>> {
    let options = build_ra_options(p);
    let header = build_ra_header(p);
    let max_opt = max_option_size.max(8);

    let mut batches: Vec<Vec<&[u8]>> = Vec::new();
    let mut current: Vec<&[u8]> = Vec::new();
    let mut used = 0usize;

    for opt in &options {
        if used > 0 && used + opt.len() > max_opt {
            // Start a new RA; keep at least one option per RA even if a
            // single option exceeds the MTU (radvd does the same).
            batches.push(std::mem::take(&mut current));
            used = 0;
        }
        if opt.len() > max_opt {
            warn!(
                "RA option (type={}) length {} exceeds max RA option size {} (RFC 6980)",
                opt[0], opt.len(), max_opt
            );
        }
        used += opt.len();
        current.push(opt.as_slice());
    }
    if !current.is_empty() {
        batches.push(current);
    }

    batches
        .into_iter()
        .map(|opts| {
            let mut msg = Vec::with_capacity(16 + opts.iter().map(|o| o.len()).sum::<usize>());
            msg.extend_from_slice(&header);
            for opt in opts {
                msg.extend_from_slice(opt);
            }
            msg
        })
        .collect()
}

/// Build the 16-byte ICMPv6 RA header (checksum left as 0x0000)
fn build_ra_header(p: &RaParams) -> [u8; 16] {
    let mut h = [0u8; 16];
    h[0] = 134u8; // Router Advertisement
    h[1] = 0u8;   // code
    // h[2..4] = checksum placeholder (filled by kernel)
    h[4] = p.cur_hop_limit;

    // Flags byte: M(7) O(6) H(5) Prf(4:3) P(2) R(1)
    let mut flags = 0u8;
    if p.managed { flags |= 0x80; }
    if p.other   { flags |= 0x40; }
    flags |= p.preference as u8;
    h[5] = flags;

    h[6..8].copy_from_slice(&p.router_lifetime.to_be_bytes());
    h[8..12].copy_from_slice(&p.reachable_time.to_be_bytes());
    h[12..16].copy_from_slice(&p.retrans_timer.to_be_bytes());
    h
}

/// Build the individual RA options in radvd's order.
fn build_ra_options(p: &RaParams) -> Vec<Vec<u8>> {
    let mut opts = Vec::new();

    // Option: Source Link-Layer Address (type=1)
    let mut sllao = Vec::with_capacity(8);
    sllao.push(1u8);
    sllao.push(1u8); // len in 8-byte units
    sllao.extend_from_slice(&p.src_mac);
    opts.push(sllao);

    // Option: MTU (type=5) if provided
    if let Some(mtu) = p.link_mtu {
        let mut o = Vec::with_capacity(8);
        o.push(5u8);
        o.push(1u8);
        o.extend_from_slice(&[0u8; 2]); // reserved
        o.extend_from_slice(&mtu.to_be_bytes());
        opts.push(o);
    }

    // Options: Prefix Information (type=3), one per prefix
    for pi in &p.prefixes {
        let mut o = Vec::with_capacity(32);
        o.push(3u8);
        o.push(4u8); // len = 4 × 8 = 32 bytes
        o.push(pi.prefix_len);
        let mut flags = 0u8;
        if pi.on_link    { flags |= 0x80; }
        if pi.autonomous { flags |= 0x40; }
        o.push(flags);
        o.extend_from_slice(&pi.valid_lifetime.to_be_bytes());
        o.extend_from_slice(&pi.preferred_lifetime.to_be_bytes());
        o.extend_from_slice(&[0u8; 4]); // reserved
        o.extend_from_slice(&pi.prefix.octets());
        opts.push(o);
    }

    // Option: RDNSS (type=25, RFC 8106 §5.1)
    // Length 以 8 字节为单位：固定头 8 字节 = 1 个单位，每个 IPv6 地址 16 字节 = 2 个单位。
    // 因此 Length = 1 + 2 * N，且必须为奇数、<= 255（最多 127 个地址）。
    if !p.rdnss.is_empty() {
        let count = p.rdnss.len().min(127);
        let mut o = Vec::with_capacity(8 + 16 * count);
        o.push(25u8);
        o.push((1 + 2 * count) as u8);
        o.extend_from_slice(&[0u8; 2]); // reserved
        let lifetime = if p.cease_adv && p.flush_rdnss_on_exit { 0 } else { p.dns_lifetime };
        o.extend_from_slice(&lifetime.to_be_bytes());
        for dns in &p.rdnss[..count] {
            o.extend_from_slice(&dns.octets());
        }
        opts.push(o);
    }

    // Options: NAT64 Pref64 (type=38, RFC 8781 §4.1)
    for p64 in &p.nat64_prefixes {
        opts.push(build_pref64_option(p64));
    }

    // Options: Route Information (type=24, RFC 4191 §4.1)
    for route in &p.routes {
        opts.push(build_route_option(route, p.cease_adv));
    }

    // Option: DNSSL (type=31, RFC 8106 §5.2)
    if !p.dnssl.is_empty() {
        if let Some(o) = build_dnssl_option(&p.dnssl, p.dnssl_lifetime, p.cease_adv && p.flush_dnssl_on_exit) {
            opts.push(o);
        }
    }

    // Option: Captive Portal (type=37, RFC 8910 §4)
    if let Some(url) = &p.captive_portal {
        if let Some(o) = build_captive_portal_option(url) {
            opts.push(o);
        }
    }

    opts
}

/// Route Information option (RFC 4191 §4.1 / radvd send.c:566-604).
/// Length is 1 (no prefix), 2 (<=64 bits), or 3 (<=128 bits).
fn build_route_option(route: &RouteInfo, cease_adv: bool) -> Vec<u8> {
    let len_units: u8 = match route.prefix_len {
        0 => 1,
        1..=64 => 2,
        _ => 3,
    };
    let prefix_bytes = (len_units as usize - 1) * 8;
    let mut o = Vec::with_capacity(len_units as usize * 8);
    o.push(ND_OPT_ROUTE_INFORMATION);
    o.push(len_units);
    o.push(route.prefix_len);
    o.push(route.preference as u8); // Prf bits 4:3
    let lifetime = if cease_adv && route.remove_on_exit { 0 } else { route.lifetime };
    o.extend_from_slice(&lifetime.to_be_bytes());
    o.extend_from_slice(&route.prefix.octets()[..prefix_bytes]);
    o
}

/// Extract the 12-byte (96-bit) NAT64 prefix from a /32../96 IPv6 address.
/// RFC 6052: bits beyond prefix_len within the first 96 bits are zero.
fn nat64_prefix_bytes(prefix: &Ipv6Addr, prefix_len: u8) -> Vec<u8> {
    let mut bytes = prefix.octets()[..12].to_vec();
    let keep_bits = prefix_len.min(96) as usize;
    let keep_bytes = keep_bits / 8;
    let rem_bits = keep_bits % 8;
    for b in bytes.iter_mut().skip(keep_bytes) {
        *b = 0;
    }
    if rem_bits > 0 {
        bytes[keep_bytes] &= 0xff << (8 - rem_bits);
    }
    bytes
}

/// NAT64 Pref64 option (RFC 8781 §4.1 / radvd send.c:293-349).
/// PLC: 96→0, 64→1, 56→2, 48→3, 40→4, 32→5.
/// Scaled Lifetime: 13-bit count of 8-second units, rounded up (min 1).
fn build_pref64_option(p: &Nat64PrefixInfo) -> Vec<u8> {
    let plc: u8 = match p.prefix_len {
        96 => 0,
        64 => 1,
        56 => 2,
        48 => 3,
        40 => 4,
        32 => 5,
        _ => 0, // rejected by validate_ra_config
    };
    let scaled = ((p.lifetime.saturating_add(7)) / 8).clamp(1, 8191) as u16;
    let mut o = Vec::with_capacity(16);
    o.push(ND_OPT_PREF64);
    o.push(2u8); // len = 2 × 8 = 16 bytes
    // RFC 8781 §4.1: 2 bytes = Scaled Lifetime (13 bits) | PLC (3 bits)
    o.extend_from_slice(&((scaled << 3) | plc as u16).to_be_bytes());
    o.extend_from_slice(&nat64_prefix_bytes(&p.prefix, p.prefix_len));
    o
}

/// DNSSL option (RFC 8106 §5.2 / radvd send.c:531-564, 655-709).
/// Domain names use RFC 1035 §3.1 label encoding (no compression) and are
/// zero-padded to a multiple of 8 octets.
fn build_dnssl_option(suffixes: &[String], lifetime: u32, flush: bool) -> Option<Vec<u8>> {
    let encoded = match encode_dnssl_domain_names(suffixes) {
        Ok(e) => e,
        Err(e) => {
            warn!("Skipping DNSSL option: {}", e);
            return None;
        }
    };
    let bytes = 8 + encoded.len();
    let len_units = (bytes + 7) / 8;
    if len_units > 255 {
        warn!("Skipping DNSSL option: {} bytes exceeds 2040-byte maximum", bytes);
        return None;
    }
    let mut o = Vec::with_capacity(len_units * 8);
    o.push(ND_OPT_DNSSL_INFORMATION);
    o.push(len_units as u8);
    o.extend_from_slice(&[0u8; 2]); // reserved
    o.extend_from_slice(&(if flush { 0 } else { lifetime }).to_be_bytes());
    o.extend_from_slice(&encoded);
    o.resize(len_units * 8, 0);
    Some(o)
}

/// Captive Portal API option (RFC 8910 §4 / radvd send.c:823-835).
fn build_captive_portal_option(url: &str) -> Option<Vec<u8>> {
    let raw = url.as_bytes();
    let bytes = 2 + raw.len();
    let len_units = (bytes + 7) / 8;
    if len_units > 255 {
        warn!("Skipping Captive Portal option: URL too long ({} bytes)", url.len());
        return None;
    }
    let mut o = Vec::with_capacity(len_units * 8);
    o.push(ND_OPT_CAPTIVE_PORTAL);
    o.push(len_units as u8);
    o.extend_from_slice(raw);
    o.resize(len_units * 8, 0);
    Some(o)
}

/// Convenience helper for the periodic timer (seconds -> Duration).
pub fn interval_duration(secs: f64) -> Duration {
    Duration::from_secs_f64(secs.max(0.001))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_params(prefix_count: usize, dns_count: usize) -> RaParams {
        RaParams {
            src_mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            prefixes: (0..prefix_count)
                .map(|i| PrefixInfo {
                    prefix: Ipv6Addr::new(0x2001, 0xdb8, i as u16, 0, 0, 0, 0, 0),
                    prefix_len: 64,
                    on_link: true,
                    autonomous: true,
                    valid_lifetime: 86400,
                    preferred_lifetime: 14400,
                })
                .collect(),
            rdnss: (1..=dns_count)
                .map(|i| Ipv6Addr::new(0x2001, 0xdb8, 0, i as u16, 0, 0, 0, 1))
                .collect(),
            dns_lifetime: 1800,
            router_lifetime: 1800,
            ..RaParams::default()
        }
    }

    fn parse_options(msg: &[u8]) -> Vec<(u8, &[u8])> {
        let mut out = Vec::new();
        let mut i = 16;
        while i + 2 <= msg.len() {
            let len = msg[i + 1] as usize * 8;
            assert!(len > 0 && i + len <= msg.len());
            out.push((msg[i], &msg[i..i + len]));
            i += len;
        }
        assert_eq!(i, msg.len(), "trailing bytes in RA");
        out
    }

    #[test]
    fn ra_intervals_respect_rfc4861_bounds() {
        assert_eq!(ra_intervals(30, None), (9.9, 30.0));
        assert_eq!(ra_intervals(600, None), (198.0, 600.0));
        assert_eq!(ra_intervals(4, None), (3.0, 4.0));
        assert_eq!(ra_intervals(30, Some(100)), (22.5, 30.0));
        assert_eq!(ra_intervals(600, Some(100)), (100.0, 600.0));
    }

    #[test]
    fn option_budget_matches_link_mtu() {
        assert_eq!(max_ra_option_size(1500, None), 1444);
        assert_eq!(max_ra_option_size(1280, None), 1224);
        assert_eq!(max_ra_option_size(600, None), 1224); // IPv6 minimum MTU
        assert_eq!(max_ra_option_size(1500, Some(1280)), 1224); // AdvRAMTU
        assert_eq!(max_ra_option_size(1280, Some(1500)), 1224); // clamped by link MTU
    }

    #[test]
    fn header_and_options_are_encoded_correctly() {
        let mut p = sample_params(1, 3);
        p.cur_hop_limit = 128;
        p.reachable_time = 30_000;
        p.retrans_timer = 1_000;
        p.link_mtu = Some(1400);
        p.prefixes[0].on_link = false;
        p.prefixes[0].autonomous = false;
        p.prefixes[0].valid_lifetime = 0xffffffff;
        p.prefixes[0].preferred_lifetime = 0;

        let msgs = build_ra_messages(&p, max_ra_option_size(1500, None));
        assert_eq!(msgs.len(), 1);
        let icmp = &msgs[0];
        assert_eq!(icmp[0], 134);
        assert_eq!(icmp[2..4], [0, 0]); // kernel fills checksum
        assert_eq!(icmp[4], 128);
        assert_eq!(u16::from_be_bytes([icmp[6], icmp[7]]), 1800);
        assert_eq!(u32::from_be_bytes(icmp[8..12].try_into().unwrap()), 30_000);
        assert_eq!(u32::from_be_bytes(icmp[12..16].try_into().unwrap()), 1_000);

        let seen: Vec<(u8, usize)> = parse_options(icmp).iter().map(|(t, o)| (*t, o.len())).collect();
        assert_eq!(seen, vec![(1, 8), (5, 8), (3, 32), (25, 56)]);

        let opts = parse_options(icmp);
        let pi = opts.iter().find(|(t, _)| *t == 3).unwrap().1;
        assert_eq!(pi[2], 64);
        assert_eq!(pi[3], 0x00); // L=0, A=0
        assert_eq!(u32::from_be_bytes(pi[4..8].try_into().unwrap()), 0xffffffff);
        assert_eq!(u32::from_be_bytes(pi[8..12].try_into().unwrap()), 0);
        let rdnss = opts.iter().find(|(t, _)| *t == 25).unwrap().1;
        assert_eq!(rdnss[1], 7); // 1 + 2 * 3
    }

    #[test]
    fn mtu_splitting_never_exceeds_budget() {
        let p = sample_params(10, 3);
        let budget = 100; // forces several RA messages
        let msgs = build_ra_messages(&p, budget);
        assert!(msgs.len() >= 4, "expected multiple RAs, got {}", msgs.len());

        for msg in &msgs {
            assert!(msg.len() <= 16 + budget, "RA message {} exceeds budget", msg.len());
            assert_eq!(msg[0], 134);
            parse_options(msg);
        }
    }

    #[test]
    fn route_pref64_dnssl_capport_are_encoded_per_rfc() {
        let mut p = sample_params(0, 0);
        p.nat64_prefixes.push(Nat64PrefixInfo {
            prefix: "64:ff9b::".parse().unwrap(),
            prefix_len: 96,
            lifetime: 1000, // ceil(1000/8) = 125
        });
        p.routes.push(RouteInfo {
            prefix: "2001:db8:1::".parse().unwrap(),
            prefix_len: 48,
            preference: Preference::High,
            lifetime: 1800,
            remove_on_exit: true,
        });
        p.routes.push(RouteInfo {
            prefix: Ipv6Addr::UNSPECIFIED,
            prefix_len: 0,
            preference: Preference::Low,
            lifetime: 0,
            remove_on_exit: false,
        });
        p.dnssl = vec!["corp.example.com".into(), "example.org".into()];
        p.dnssl_lifetime = 3600;
        p.captive_portal = Some("http://portal.example.com/captive".into());

        let msgs = build_ra_messages(&p, max_ra_option_size(1500, None));
        assert_eq!(msgs.len(), 1);
        let opts = parse_options(&msgs[0]);
        assert_eq!(
            opts.iter().map(|(t, _)| *t).collect::<Vec<_>>(),
            vec![1, 38, 24, 24, 31, 37]
        );

        // PREF64: len=2, scaled=125 (0x7d) | plc=0 (96 bits), 12-byte prefix
        let p64 = opts[1].1;
        assert_eq!(p64.len(), 16);
        assert_eq!(p64[1], 2);
        assert_eq!(u16::from_be_bytes([p64[2], p64[3]]), (125 << 3) | 0);
        assert_eq!(&p64[4..], &"64:ff9b::".parse::<Ipv6Addr>().unwrap().octets()[..12]);

        // Route /48: len=2 (8-byte prefix), Prf=High (0x08), lifetime=1800
        let r48 = opts[2].1;
        assert_eq!(r48[1], 2);
        assert_eq!(r48[2], 48);
        assert_eq!(r48[3], 0x08);
        assert_eq!(u32::from_be_bytes(r48[4..8].try_into().unwrap()), 1800);
        assert_eq!(&r48[8..], &"2001:db8:1::".parse::<Ipv6Addr>().unwrap().octets()[..8]);

        // Route ::/0: len=1 (no prefix), Prf=Low (0x18)
        let r0 = opts[3].1;
        assert_eq!(r0.len(), 8);
        assert_eq!(r0[2], 0);
        assert_eq!(r0[3], 0x18);

        // DNSSL: RFC 1035 labels, padded to 8-byte boundary
        let dnssl = opts[4].1;
        assert_eq!(dnssl[1] as usize * 8, dnssl.len());
        assert_eq!(u32::from_be_bytes(dnssl[4..8].try_into().unwrap()), 3600);
        let expected = b"\x04corp\x07example\x03com\x00\x07example\x03org\x00";
        assert_eq!(&dnssl[8..8 + expected.len()], expected);
        assert!(dnssl[8 + expected.len()..].iter().all(|b| *b == 0));

        // Captive Portal: UTF-8 URL padded to 8-byte boundary
        let cap = opts[5].1;
        assert_eq!(cap[1] as usize * 8, cap.len());
        let url = b"http://portal.example.com/captive";
        assert_eq!(&cap[2..2 + url.len()], url);
        assert!(cap[2 + url.len()..].iter().all(|b| *b == 0));
    }

    #[test]
    fn cease_adv_flushes_dnssl_rdnss_and_routes() {
        let mut p = sample_params(0, 1);
        p.dnssl = vec!["example.org".into()];
        p.dnssl_lifetime = 3600;
        p.routes.push(RouteInfo {
            prefix: "2001:db8::".parse().unwrap(),
            prefix_len: 64,
            preference: Preference::Medium,
            lifetime: 1800,
            remove_on_exit: true,
        });
        p.cease_adv = true;
        p.flush_dnssl_on_exit = true;
        p.flush_rdnss_on_exit = true;
        p.router_lifetime = 0;

        let msgs = build_ra_messages(&p, 1444);
        let opts = parse_options(&msgs[0]);
        assert_eq!(u32::from_be_bytes(opts.iter().find(|(t, _)| *t == 25).unwrap().1[4..8].try_into().unwrap()), 0);
        assert_eq!(u32::from_be_bytes(opts.iter().find(|(t, _)| *t == 31).unwrap().1[4..8].try_into().unwrap()), 0);
        assert_eq!(u32::from_be_bytes(opts.iter().find(|(t, _)| *t == 24).unwrap().1[4..8].try_into().unwrap()), 0);
    }

    #[test]
    fn validate_rejects_invalid_configs() {
        let mut cfg = RaConfig {
            enable: true,
            interface: "eth0".into(),
            preference: "high".into(),
            interval: 30,
            min_interval: None,
            managed: false,
            other: true,
            router_lifetime: 1800,
            cur_hop_limit: 64,
            reachable_time: 0,
            retrans_timer: 0,
            link_mtu: None,
            rdnss: vec![],
            dns_lifetime: None,
            flush_rdnss_on_exit: false,
            dnssl: vec![],
            dnssl_lifetime: None,
            flush_dnssl_on_exit: false,
            routes: vec![],
            nat64_prefixes: vec![],
            captive_portal: None,
            clients: vec![],
            unicast_only: false,
            unrestricted_unicast: false,
            adv_ra_src_address: None,
            ra_mtu: None,
            suppress_other_routers: false,
            prefix: crate::config::RaPrefixConfig::default(),
        };
        assert_eq!(validate_ra_config(&cfg, 1500).unwrap(), (9.9, 30.0));
        assert_eq!(effective_dns_lifetime(&cfg, 30.0), 90);
        assert_eq!(effective_dnssl_lifetime(&cfg, 30.0), 90);

        cfg.prefix.preferred_lifetime = 100_000;
        assert!(validate_ra_config(&cfg, 1500).is_err());
        cfg.prefix.preferred_lifetime = 14_400;

        cfg.cur_hop_limit = 1;
        assert!(validate_ra_config(&cfg, 1500).is_err());
        cfg.cur_hop_limit = 64;

        cfg.link_mtu = Some(900);
        assert!(validate_ra_config(&cfg, 1500).is_err());
        cfg.link_mtu = Some(1400);
        assert!(validate_ra_config(&cfg, 1300).is_err());
        cfg.link_mtu = None;
        assert!(validate_ra_config(&cfg, 1500).is_ok());

        cfg.ra_mtu = Some(1280);
        assert!(validate_ra_config(&cfg, 1500).is_ok());
        cfg.ra_mtu = Some(1600);
        assert!(validate_ra_config(&cfg, 1500).is_err());
        cfg.ra_mtu = None;

        cfg.dnssl = vec!["bad..label".into()];
        assert!(validate_ra_config(&cfg, 1500).is_err());
        cfg.dnssl = vec!["corp.example.com".into()];
        assert!(validate_ra_config(&cfg, 1500).is_ok());

        cfg.nat64_prefixes.push(crate::config::RaNat64PrefixConfig {
            prefix: "64:ff9b::".parse().unwrap(),
            prefix_len: 96,
            lifetime: MAX_PREF64_LIFETIME,
        });
        assert!(validate_ra_config(&cfg, 1500).is_ok());
        cfg.nat64_prefixes[0].prefix_len = 48;
        assert!(validate_ra_config(&cfg, 1500).is_ok());
        cfg.nat64_prefixes[0].prefix = "64:ff9b:0:1::".parse().unwrap();
        assert!(validate_ra_config(&cfg, 1500).is_err()); // non-zero bits beyond /48
        cfg.nat64_prefixes[0].prefix = "64:ff9b::".parse().unwrap();
        cfg.nat64_prefixes[0].lifetime = MAX_PREF64_LIFETIME + 8;
        assert!(validate_ra_config(&cfg, 1500).is_err());

        cfg.captive_portal = Some("x".repeat(254));
        assert!(validate_ra_config(&cfg, 1500).is_err());
    }
}
