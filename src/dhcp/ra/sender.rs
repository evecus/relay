//! RA sender, Router Solicitation responder, suppress-other-routers,
//! prefix lifetime tracking, client whitelist and interface state integration.

use super::builder::{
    build_ra_messages, effective_dnssl_lifetime, effective_dns_lifetime, interval_duration,
    max_ra_option_size, rand_between, random_ra_delay, validate_ra_config, Nat64PrefixInfo,
    Preference, PrefixInfo, RaParams, RouteInfo, MAX_INITIAL_RTR_ADVERTISEMENTS,
    MAX_INITIAL_RTR_ADVERT_INTERVAL, MIN_ADV_VALID_LIFETIME, MIN_DELAY_BETWEEN_RAS,
};
use super::listener::{listen_for_prefixes, RsEvent, SharedPrefixes, SharedRouters};
use super::netlink::{read_iface_state, watch_interface, InterfaceState, SharedIfState};
use crate::config::RaConfig;
use crate::dhcp::v4::pool::get_iface_index_pub;
use anyhow::{bail, Result};
use std::collections::{HashMap, HashSet};
use std::net::Ipv6Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, RwLock};
use tokio::time;
use tracing::{debug, info, warn};

const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);

pub async fn serve(cfg: RaConfig) -> Result<()> {
    let ifindex = get_iface_index_pub(&cfg.interface)?;
    let initial_state = read_iface_state(&cfg.interface)?;
    if initial_state.link_local.is_none() {
        bail!("No link-local IPv6 address found on {}", cfg.interface);
    }
    let (min_interval, max_interval) = validate_ra_config(&cfg, initial_state.mtu)?;
    if let Some(src) = cfg.adv_ra_src_address {
        if !iface_has_ipv6_addr(&cfg.interface, src) {
            bail!("adv-ra-src-address {} is not configured on {}", src, cfg.interface);
        }
    }
    let router_lifetime = effective_router_lifetime(&cfg, max_interval);
    let dns_lifetime = effective_dns_lifetime(&cfg, max_interval);
    let dnssl_lifetime = effective_dnssl_lifetime(&cfg, max_interval);
    let pref = Preference::from_str(&cfg.preference);
    let state: SharedIfState = Arc::new(RwLock::new(initial_state));

    let prefixes: SharedPrefixes = Arc::new(RwLock::new(Vec::new()));
    let routers: SharedRouters = Arc::new(RwLock::new(Vec::new()));
    let (rs_tx, mut rs_rx) = mpsc::channel::<RsEvent>(16);

    // netlink watcher for link-local / MTU / link status changes
    {
        let iface = cfg.interface.clone();
        let s = state.clone();
        tokio::spawn(async move {
            if let Err(e) = watch_interface(&iface, ifindex, s).await {
                warn!("RA netlink watcher error: {}", e);
            }
        });
    }

    // RA / RS listener (ff02::1 + ff02::2, bound to the interface)
    {
        let iface = cfg.interface.clone();
        let p = prefixes.clone();
        let r = routers.clone();
        let s = state.clone();
        let ra_cfg = cfg.clone();
        tokio::spawn(async move {
            if let Err(e) = listen_for_prefixes(&iface, p, r, s, ra_cfg, rs_tx).await {
                warn!("RA prefix listener error: {}", e);
            }
        });
    }

    // suppress-other-routers sender if enabled
    if cfg.suppress_other_routers {
        let iface = cfg.interface.clone();
        let r = routers.clone();
        let s = state.clone();
        tokio::spawn(async move {
            if let Err(e) = suppress_loop(&iface, ifindex, r, s).await {
                warn!("suppress-other-routers error: {}", e);
            }
        });
    }

    let sock = RaSocket::open(&cfg.interface)?;
    let prefix_snapshot = Arc::new(RwLock::new(Vec::<PrefixInfo>::new()));
    // RFC 4861 §6.2.5: send a final RA when the RA task is dropped
    let _final_ra = FinalRaGuard {
        sock: RaSocket::open(&cfg.interface).ok(),
        cfg: cfg.clone(),
        state: state.clone(),
        prefixes: prefixes.clone(),
        prefix_snapshot: prefix_snapshot.clone(),
        ifindex,
        preference: pref,
        max_interval,
    };

    info!(
        "RA sender on {} (interval=[{:.1}, {:.1}]s, preference={:?}, lifetime={}s, dns-lifetime={}s, dnssl-lifetime={}s, clients={}, unicast-only={})",
        cfg.interface, min_interval, max_interval, cfg.preference, router_lifetime, dns_lifetime,
        dnssl_lifetime, cfg.clients.len(), cfg.unicast_only
    );

    let mut sender = RaSender {
        cfg: &cfg,
        prefixes: &prefixes,
        state: &state,
        prefix_snapshot: &prefix_snapshot,
        sock: &sock,
        ifindex,
        pref,
        min_interval,
        max_interval,
        router_lifetime,
        dns_lifetime,
        dnssl_lifetime,
        racount: 0,
        last_multicast: Instant::now(),
        last_ra_time: Instant::now(),
        lifetimes: HashMap::new(),
    };

    // RFC 4861 §6.2.4: first 3 RAs are sent at <= 16s intervals
    sender.send_periodic().await?;
    let mut next_deadline = time::Instant::now() + interval_duration(sender.next_interval());

    loop {
        tokio::select! {
            _ = time::sleep_until(next_deadline) => {
                if let Err(e) = sender.send_periodic().await {
                    warn!("RA send error: {}", e);
                }
                next_deadline = time::Instant::now() + interval_duration(sender.next_interval());
            }
            maybe_rs = rs_rx.recv() => {
                let Some(rs) = maybe_rs else {
                    warn!("RA listener stopped, shutting down RA sender");
                    break;
                };
                if let Some(delay) = sender.handle_rs(rs).await {
                    let candidate = time::Instant::now() + interval_duration(delay);
                    if candidate < next_deadline {
                        next_deadline = candidate;
                    }
                }
            }
        }
    }
    Ok(())
}

/// RFC 4861 §6.2.1 / radvd check_ip6_forwarding(): never advertise a non-zero
/// Router Lifetime if this host does not forward IPv6 packets. Also enforce
/// Router Lifetime >= MaxRtrAdvInterval when non-zero.
fn effective_router_lifetime(cfg: &RaConfig, max_interval: f64) -> u16 {
    if !ipv6_forwarding_enabled(&cfg.interface) {
        warn!(
            "IPv6 forwarding disabled (on {} or all), advertising Router Lifetime = 0",
            cfg.interface
        );
        return 0;
    }
    if cfg.router_lifetime == 0 {
        return 0;
    }
    (cfg.router_lifetime as f64).max(max_interval).min(65535.0) as u16
}

fn ipv6_forwarding_enabled(iface: &str) -> bool {
    for path in [
        format!("/proc/sys/net/ipv6/conf/{}/forwarding", iface),
        "/proc/sys/net/ipv6/conf/all/forwarding".to_string(),
    ] {
        if let Ok(s) = std::fs::read_to_string(&path) {
            if s.trim() == "0" {
                return false;
            }
        }
    }
    true
}

/// Check whether `addr` is assigned to `iface` (for AdvRASrcAddress validation).
fn iface_has_ipv6_addr(iface: &str, addr: Ipv6Addr) -> bool {
    let Ok(content) = std::fs::read_to_string("/proc/net/if_inet6") else { return false };
    let target = addr.octets();
    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() != 6 || parts[5] != iface || parts[0].len() != 32 {
            continue;
        }
        let mut bytes = [0u8; 16];
        let mut ok = true;
        for (i, b) in bytes.iter_mut().enumerate() {
            match u8::from_str_radix(&parts[0][i * 2..i * 2 + 2], 16) {
                Ok(v) => *b = v,
                Err(_) => { ok = false; break; }
            }
        }
        if ok && bytes == target {
            return true;
        }
    }
    false
}

/// Tracked lifetime state for one learned prefix.
struct PrefixLifetime {
    /// Upstream RA timestamp; a change resets the countdown.
    learned_at: Instant,
    last_applied_at: Instant,
    valid: u32,
    preferred: u32,
}

/// Where to send an RA according to Clients / UnicastOnly / UnrestrictedUnicast
/// (radvd send.c:99-145).
#[derive(Debug)]
enum ClientAction {
    Multicast,
    Unicast(Ipv6Addr),
    ClientList(Vec<Ipv6Addr>),
    Skip,
}

struct RaSender<'a> {
    cfg: &'a RaConfig,
    prefixes: &'a SharedPrefixes,
    state: &'a SharedIfState,
    prefix_snapshot: &'a Arc<RwLock<Vec<PrefixInfo>>>,
    sock: &'a RaSocket,
    ifindex: i32,
    pref: Preference,
    min_interval: f64,
    max_interval: f64,
    router_lifetime: u16,
    dns_lifetime: u32,
    dnssl_lifetime: u32,
    racount: u32,
    last_multicast: Instant,
    last_ra_time: Instant,
    lifetimes: HashMap<Ipv6Addr, PrefixLifetime>,
}

impl RaSender<'_> {
    /// RFC 4861 §6.2.4 / radvd interface.c:381: first 3 RAs are sent at
    /// <= MAX_INITIAL_RTR_ADVERT_INTERVAL (16s), then randomized in [Min, Max].
    fn next_interval(&self) -> f64 {
        if self.racount < MAX_INITIAL_RTR_ADVERTISEMENTS {
            MAX_INITIAL_RTR_ADVERT_INTERVAL.min(self.max_interval)
        } else {
            rand_between(self.min_interval, self.max_interval)
        }
    }

    /// radvd send.c:99-145: Clients list, ignored entries, UnicastOnly and
    /// UnrestrictedUnicast.
    fn client_action(&self, rs_src: Option<Ipv6Addr>) -> ClientAction {
        if self.cfg.clients.is_empty() {
            return match rs_src {
                Some(ip) => ClientAction::Unicast(ip),
                None if self.cfg.unicast_only => ClientAction::Skip,
                None => ClientAction::Multicast,
            };
        }
        match rs_src {
            None => ClientAction::ClientList(
                self.cfg.clients.iter().filter(|c| !c.ignored).map(|c| c.address).collect()
            ),
            Some(ip) => {
                match self.cfg.clients.iter().find(|c| c.address == ip) {
                    Some(c) if c.ignored => ClientAction::Skip,
                    Some(_) => ClientAction::Unicast(ip),
                    None if self.cfg.unrestricted_unicast => ClientAction::Unicast(ip),
                    None => ClientAction::Skip,
                }
            }
        }
    }

    /// Build the current RA parameters, respecting interface state and
    /// decrementing prefix lifetimes (radvd send.c:175-204).
    async fn prepare(&mut self) -> Option<(RaParams, InterfaceState)> {
        let s = *self.state.read().await;
        if !s.up {
            debug!("RA interface {} is down, skipping advertisement", self.cfg.interface);
            return None;
        }
        s.link_local?; // require an active link-local address

        let now = Instant::now();
        self.last_ra_time = now;
        let learned = self.prefixes.read().await.clone();
        let mut active = HashSet::new();
        let mut prefix_infos = Vec::new();

        for lp in learned {
            active.insert(lp.prefix);
            let entry = self.lifetimes.entry(lp.prefix).or_insert_with(|| PrefixLifetime {
                learned_at: lp.learned_at,
                last_applied_at: now,
                valid: self.cfg.prefix.valid_lifetime,
                preferred: self.cfg.prefix.preferred_lifetime,
            });
            if entry.learned_at != lp.learned_at {
                // Upstream refreshed this prefix: reset lifetimes
                entry.learned_at = lp.learned_at;
                entry.valid = self.cfg.prefix.valid_lifetime;
                entry.preferred = self.cfg.prefix.preferred_lifetime;
                entry.last_applied_at = now;
            }
            if self.cfg.prefix.decrement_lifetimes {
                let dt = now.saturating_duration_since(entry.last_applied_at).as_secs() as u32;
                entry.valid = entry.valid.saturating_sub(dt);
                entry.preferred = entry.preferred.saturating_sub(dt);
                entry.last_applied_at = now;
                if entry.preferred == 0 {
                    debug!("Ceasing advertisement of {}/{} (preferred lifetime expired)", lp.prefix, lp.prefix_len);
                    continue;
                }
            }
            prefix_infos.push(PrefixInfo {
                prefix: lp.prefix,
                prefix_len: lp.prefix_len,
                on_link: self.cfg.prefix.on_link,
                autonomous: self.cfg.prefix.autonomous,
                valid_lifetime: entry.valid,
                preferred_lifetime: entry.preferred,
            });
        }
        self.lifetimes.retain(|k, _| active.contains(k));
        *self.prefix_snapshot.write().await = prefix_infos.clone();

        let link_mtu = self.cfg.link_mtu.filter(|m| *m <= s.mtu);
        let params = RaParams {
            src_mac: s.mac,
            prefixes: prefix_infos,
            rdnss: self.cfg.rdnss.clone(),
            dns_lifetime: self.dns_lifetime,
            dnssl: self.cfg.dnssl.clone(),
            dnssl_lifetime: self.dnssl_lifetime,
            routes: self.cfg.routes.iter().map(|r| RouteInfo {
                prefix: r.prefix,
                prefix_len: r.prefix_len,
                preference: Preference::from_str(&r.preference),
                lifetime: r.lifetime,
                remove_on_exit: r.remove_on_exit,
            }).collect(),
            nat64_prefixes: self.cfg.nat64_prefixes.iter().map(|p| Nat64PrefixInfo {
                prefix: p.prefix,
                prefix_len: p.prefix_len,
                lifetime: p.lifetime,
            }).collect(),
            captive_portal: self.cfg.captive_portal.clone(),
            router_lifetime: self.router_lifetime,
            managed: self.cfg.managed,
            other: self.cfg.other,
            preference: self.pref,
            cur_hop_limit: self.cfg.cur_hop_limit,
            reachable_time: self.cfg.reachable_time,
            retrans_timer: self.cfg.retrans_timer,
            link_mtu,
            cease_adv: false,
            flush_rdnss_on_exit: self.cfg.flush_rdnss_on_exit,
            flush_dnssl_on_exit: self.cfg.flush_dnssl_on_exit,
        };
        Some((params, s))
    }

    fn ra_source(&self, s: &InterfaceState) -> Option<Ipv6Addr> {
        self.cfg.adv_ra_src_address.or(s.link_local)
    }

    fn send_params(&self, params: &RaParams, dst: Ipv6Addr, s: &InterfaceState) -> Result<()> {
        let Some(src_ip) = self.ra_source(s) else { return Ok(()) };
        let msgs = build_ra_messages(params, max_ra_option_size(s.mtu, self.cfg.ra_mtu));
        for msg in &msgs {
            self.sock.send_to(msg, dst, src_ip, self.ifindex)?;
        }
        Ok(())
    }

    /// Periodic RA: multicast by default, or unicast to each authorized client
    /// when Clients is configured (radvd send.c:99-145).
    async fn send_periodic(&mut self) -> Result<()> {
        let Some((params, s)) = self.prepare().await else { return Ok(()) };
        let prefix_count = params.prefixes.len();
        let lifetime = params.router_lifetime;
        match self.client_action(None) {
            ClientAction::Multicast => {
                self.send_params(&params, ALL_NODES, &s)?;
                self.last_multicast = Instant::now();
                if self.racount < MAX_INITIAL_RTR_ADVERTISEMENTS {
                    self.racount += 1;
                }
                debug!("Sent multicast RA on {} ({} prefixes, lifetime={}s)", self.cfg.interface, prefix_count, lifetime);
            }
            ClientAction::ClientList(targets) => {
                for dst in targets {
                    self.send_params(&params, dst, &s)?;
                }
                debug!("Sent unicast RAs to {} clients on {} ({} prefixes)",
                    self.cfg.clients.len(), self.cfg.interface, prefix_count);
            }
            ClientAction::Skip => {
                debug!("UnicastOnly: skipping periodic multicast RA on {}", self.cfg.interface);
            }
            ClientAction::Unicast(_) => unreachable!(),
        }
        Ok(())
    }

    /// Handle a validated RS (RFC 4861 §6.2.6, RFC 7772 §5.1, radvd process.c:123).
    /// Returns the delay (seconds) until the next multicast RA, if rescheduled.
    async fn handle_rs(&mut self, rs: RsEvent) -> Option<f64> {
        // RFC 7772 unicast reply: source is not unspecified. With AF_INET6
        // SOCK_RAW + IPV6_PKTINFO the kernel resolves the link-layer address,
        // so SLLA is not required (matches radvd's behaviour).
        if !rs.src_ip.is_unspecified() {
            match self.client_action(Some(rs.src_ip)) {
                ClientAction::Unicast(dst) => {
                    if let Some((params, s)) = self.prepare().await {
                        if let Err(e) = self.send_params(&params, dst, &s) {
                            debug!("Failed to send solicited unicast RA to {}: {}", dst, e);
                        } else {
                            debug!("Sent solicited unicast RA to {} on {}", dst, self.cfg.interface);
                        }
                    }
                }
                ClientAction::Skip => {
                    debug!("Ignoring RS from unauthorized client {} on {}", rs.src_ip, self.cfg.interface);
                }
                _ => {}
            }
            return None;
        }

        // Multicast reply path: only when permitted, and enforce
        // MIN_DELAY_BETWEEN_RAS (3s).
        if !matches!(self.client_action(None), ClientAction::Multicast) {
            return None;
        }
        let elapsed = self.last_multicast.elapsed().as_secs_f64();
        if elapsed >= MIN_DELAY_BETWEEN_RAS {
            if let Err(e) = self.send_periodic().await {
                warn!("Solicited multicast RA send error: {}", e);
            }
            Some(self.next_interval())
        } else {
            let delay = random_ra_delay();
            let next = MIN_DELAY_BETWEEN_RAS - elapsed + delay;
            debug!("Rate-limiting solicited RA on {}, rescheduling in {:.2}s", self.cfg.interface, next);
            Some(next)
        }
    }
}

/// Send periodic RAs with Router Lifetime = 0 sourced from each upstream
/// router's own link-local address (RFC 4861 §6.2.5).
async fn suppress_loop(
    iface: &str,
    ifindex: i32,
    routers: SharedRouters,
    state: SharedIfState,
) -> Result<()> {
    info!("suppress-other-routers: monitoring {} for foreign RAs", iface);

    let sock = RaSocket::open(iface)?;
    let mut ticker = time::interval(Duration::from_secs(5));
    loop {
        ticker.tick().await;
        if !ipv6_forwarding_enabled(iface) {
            continue;
        }
        let mut list = routers.write().await;
        list.retain(|r| r.last_seen.elapsed() < Duration::from_secs(1800));
        let targets: Vec<_> = list.iter().cloned().collect();
        drop(list);

        let s = *state.read().await;
        if !s.up {
            continue;
        }
        for router in targets {
            if Some(router.link_local) == s.link_local {
                continue;
            }
            let params = RaParams {
                src_mac: router.mac,
                router_lifetime: 0, // RFC 4861: retire this default router
                preference: Preference::Low,
                cur_hop_limit: 64,
                ..RaParams::default()
            };
            for msg in build_ra_messages(&params, max_ra_option_size(s.mtu, None)) {
                if let Err(e) = sock.send_to(&msg, ALL_NODES, router.link_local, ifindex) {
                    debug!("suppress send error for {}: {}", router.link_local, e);
                }
            }
        }
    }
}

/// Emits a final RA with Router Lifetime = 0 when the RA task is dropped
/// (RFC 4861 §6.2.5 SHOULD, matching radvd's stop_adverts).
struct FinalRaGuard {
    sock: Option<RaSocket>,
    cfg: RaConfig,
    state: SharedIfState,
    prefixes: SharedPrefixes,
    prefix_snapshot: Arc<RwLock<Vec<PrefixInfo>>>,
    ifindex: i32,
    preference: Preference,
    max_interval: f64,
}

impl Drop for FinalRaGuard {
    fn drop(&mut self) {
        let Some(sock) = &self.sock else { return };
        let Ok(s) = self.state.try_read() else { return };
        let Some(src_ip) = self.cfg.adv_ra_src_address.or(s.link_local) else { return };
        if !s.up {
            return;
        }
        let mut params = RaParams {
            src_mac: s.mac,
            rdnss: self.cfg.rdnss.clone(),
            dns_lifetime: effective_dns_lifetime(&self.cfg, self.max_interval),
            dnssl: self.cfg.dnssl.clone(),
            dnssl_lifetime: effective_dnssl_lifetime(&self.cfg, self.max_interval),
            routes: self.cfg.routes.iter().map(|r| RouteInfo {
                prefix: r.prefix,
                prefix_len: r.prefix_len,
                preference: Preference::from_str(&r.preference),
                lifetime: r.lifetime,
                remove_on_exit: r.remove_on_exit,
            }).collect(),
            nat64_prefixes: self.cfg.nat64_prefixes.iter().map(|p| Nat64PrefixInfo {
                prefix: p.prefix,
                prefix_len: p.prefix_len,
                lifetime: p.lifetime,
            }).collect(),
            captive_portal: self.cfg.captive_portal.clone(),
            router_lifetime: 0,
            preference: self.preference,
            cur_hop_limit: self.cfg.cur_hop_limit,
            cease_adv: true,
            flush_rdnss_on_exit: self.cfg.flush_rdnss_on_exit,
            flush_dnssl_on_exit: self.cfg.flush_dnssl_on_exit,
            ..RaParams::default()
        };
        // DeprecatePrefixFlag (RFC 4862 §5.5.3): deprecate our prefixes on exit
        if self.cfg.prefix.deprecate_on_exit {
            let mut current = self.prefix_snapshot.try_read()
                .map(|v| v.clone())
                .unwrap_or_default();
            // If no regular RA has been sent yet, fall back to the learned prefixes.
            if current.is_empty() {
                if let Ok(learned) = self.prefixes.try_read() {
                    current = learned.iter().map(|lp| PrefixInfo {
                        prefix: lp.prefix,
                        prefix_len: lp.prefix_len,
                        on_link: self.cfg.prefix.on_link,
                        autonomous: self.cfg.prefix.autonomous,
                        valid_lifetime: self.cfg.prefix.valid_lifetime,
                        preferred_lifetime: self.cfg.prefix.preferred_lifetime,
                    }).collect();
                }
            }
            params.prefixes = current.into_iter().map(|p| PrefixInfo {
                valid_lifetime: p.valid_lifetime.min(MIN_ADV_VALID_LIFETIME),
                preferred_lifetime: 0,
                ..p
            }).collect();
        }
        for msg in build_ra_messages(&params, max_ra_option_size(s.mtu, self.cfg.ra_mtu)) {
            if let Err(e) = sock.send_to(&msg, ALL_NODES, src_ip, self.ifindex) {
                debug!("final RA send error: {}", e);
            }
        }
    }
}

// ─── AF_INET6 raw socket with IPV6_PKTINFO + IPV6_CHECKSUM ───────────────────

struct RaSocket {
    fd: libc::c_int,
}

impl RaSocket {
    fn open(iface: &str) -> Result<Self> {
        let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_RAW, libc::IPPROTO_ICMPV6) };
        if fd < 0 {
            bail!("socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6): {}", std::io::Error::last_os_error());
        }
        let sock = Self { fd };
        let set_int = |level: libc::c_int, opt: libc::c_int, val: libc::c_int| -> Result<()> {
            if unsafe {
                libc::setsockopt(
                    fd, level, opt,
                    &val as *const libc::c_int as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            } != 0 {
                bail!("setsockopt({}, {}): {}", level, opt, std::io::Error::last_os_error());
            }
            Ok(())
        };
        // Kernel computes the ICMPv6 checksum at offset 2 (RFC 4443).
        // On Linux this sockopt uses IPPROTO_RAW as its level (radvd socket.c:48).
        #[cfg(target_os = "linux")]
        let csum_level = libc::IPPROTO_RAW;
        #[cfg(not(target_os = "linux"))]
        let csum_level = libc::IPPROTO_IPV6;
        set_int(csum_level, libc::IPV6_CHECKSUM, 2)?;
        // RFC 4861 §6.1.2: all ND messages must have Hop Limit = 255
        set_int(libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_HOPS, 255)?;
        set_int(libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS, 255)?;
        set_int(libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_LOOP, 0)?;
        bind_to_device(fd, iface)?;
        Ok(sock)
    }

    fn send_to(&self, msg: &[u8], dst: Ipv6Addr, src: Ipv6Addr, ifindex: i32) -> Result<()> {
        let mut sin6: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        sin6.sin6_family = libc::AF_INET6 as u16;
        sin6.sin6_addr = libc::in6_addr { s6_addr: dst.octets() };
        let o = dst.octets();
        let link_local = o[0] == 0xfe && (o[1] & 0xc0) == 0x80;
        let mc_link_local = o[0] == 0xff && (o[1] & 0x0f) == 0x02;
        if link_local || mc_link_local {
            sin6.sin6_scope_id = ifindex as u32;
        }

        let pktinfo = libc::in6_pktinfo {
            ipi6_addr: libc::in6_addr { s6_addr: src.octets() },
            ipi6_ifindex: ifindex as u32,
        };
        let mut cmsg_buf = [0u64; 8]; // 8-byte aligned, >= CMSG_SPACE(in6_pktinfo)
        let mut iov = libc::iovec {
            iov_base: msg.as_ptr() as *mut libc::c_void,
            iov_len: msg.len(),
        };
        let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
        hdr.msg_name = &mut sin6 as *mut libc::sockaddr_in6 as *mut libc::c_void;
        hdr.msg_namelen = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        hdr.msg_iov = &mut iov;
        hdr.msg_iovlen = 1;
        hdr.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
        hdr.msg_controllen =
            unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::in6_pktinfo>() as _) as _ };

        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&hdr);
            if cmsg.is_null() {
                bail!("CMSG_FIRSTHDR returned null");
            }
            (*cmsg).cmsg_level = libc::IPPROTO_IPV6;
            (*cmsg).cmsg_type = libc::IPV6_PKTINFO;
            (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::in6_pktinfo>() as _) as _;
            std::ptr::copy_nonoverlapping(
                &pktinfo as *const libc::in6_pktinfo as *const u8,
                libc::CMSG_DATA(cmsg),
                std::mem::size_of::<libc::in6_pktinfo>(),
            );
        }
        let sent = unsafe { libc::sendmsg(self.fd, &hdr, 0) };
        if sent < 0 {
            bail!("sendmsg RA: {}", std::io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for RaSocket {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd); }
    }
}

#[cfg(target_os = "linux")]
fn bind_to_device(fd: libc::c_int, iface: &str) -> Result<()> {
    let iface_cstr = std::ffi::CString::new(iface)?;
    if unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            iface_cstr.as_ptr() as *const libc::c_void,
            iface_cstr.as_bytes().len() as libc::socklen_t,
        )
    } != 0 {
        bail!("SO_BINDTODEVICE {}: {}", iface, std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn bind_to_device(_fd: libc::c_int, _iface: &str) -> Result<()> {
    Ok(())
}
