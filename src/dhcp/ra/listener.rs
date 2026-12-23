//! Listen on the link for upstream RAs (ICMPv6 type 134) and client
//! Router Solicitations (ICMPv6 type 133).
//!
//! - RAs are sent to ff02::1 (All Nodes), NOT ff02::2 (All Routers, which is
//!   the destination of Router Solicitations). Joining the wrong group caused
//!   the learned prefix list to stay empty.
//! - RS are sent to ff02::2; receiving them lets us answer solicited RAs
//!   (RFC 4861 §6.2.6 / RFC 7772) instead of waiting for the next timer tick.
//! - IPV6_RECVHOPLIMIT + recvmsg enforces the RFC 4861 hop-limit=255 check.

use super::builder::{ND_OPT_DNSSL_INFORMATION, ND_OPT_ROUTE_INFORMATION};
use super::netlink::SharedIfState;
use crate::config::RaConfig;
use anyhow::{bail, Result};
use std::net::Ipv6Addr;
use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::Arc;
use tokio::io::unix::AsyncFd;
use tokio::sync::{mpsc, RwLock};
use tracing::{debug, info, warn};

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct LearnedPrefix {
    pub prefix: Ipv6Addr,
    pub prefix_len: u8,
    pub valid_lifetime: u32,
    pub preferred_lifetime: u32,
    /// Last time an upstream RA refreshed this prefix (resets decrementing lifetimes)
    pub learned_at: std::time::Instant,
}

/// An active upstream router learned from its Router Advertisement.
#[derive(Debug, Clone)]
pub struct UpstreamRouter {
    pub link_local: Ipv6Addr,
    pub mac: [u8; 6],
    pub last_seen: std::time::Instant,
}

/// A validated Router Solicitation forwarded to the RA sender.
#[derive(Debug, Clone)]
pub struct RsEvent {
    pub src_ip: Ipv6Addr,
}

pub type SharedPrefixes = Arc<RwLock<Vec<LearnedPrefix>>>;
pub type SharedRouters = Arc<RwLock<Vec<UpstreamRouter>>>;

/// Listen for incoming RA (type=134) and RS (type=133) packets on `iface`.
pub async fn listen_for_prefixes(
    iface: &str,
    prefixes: SharedPrefixes,
    routers: SharedRouters,
    state: SharedIfState,
    cfg: RaConfig,
    rs_tx: mpsc::Sender<RsEvent>,
) -> Result<()> {
    // Open raw ICMPv6 socket via libc directly (avoids socket2 version issues)
    let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_RAW, libc::IPPROTO_ICMPV6) };
    if fd < 0 {
        bail!("socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6): {}", std::io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };

    // Set non-blocking for AsyncFd
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL, 0);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            bail!("fcntl(O_NONBLOCK): {}", std::io::Error::last_os_error());
        }
    }

    // Bind reception to the interface (IPV6_MULTICAST_IF only affects sending)
    bind_to_device_v6_fd(fd, iface)?;
    // Receive hop limit in ancillary data so we can enforce RFC 4861 §6.1.2
    set_recv_hoplimit_v6(fd)?;
    // Don't receive our own multicast RAs back
    set_multicast_loop_v6(fd, false)?;
    join_multicast_v6_fd(fd, iface, "ff02::1")?; // All Nodes: upstream RAs
    join_multicast_v6_fd(fd, iface, "ff02::2")?; // All Routers: client RS

    // SAFETY: `owned` is a freshly created, owned non-blocking raw socket fd
    // that has not been registered with any other reactor.
    let async_fd = unsafe { AsyncFd::register(owned) }?;
    info!("RA listener on {} watching RAs (ff02::1) and RS (ff02::2)", iface);

    loop {
        let mut guard = async_fd.readable().await?;
        match recv_icmpv6(fd) {
            RecvResult::WouldBlock => {
                guard.clear_ready();
                continue;
            }
            RecvResult::Error(err) => {
                debug!("RA listener recvmsg error: {}", err);
                continue;
            }
            RecvResult::Packet { buf, n, src_ip, hoplimit } => {
                // RFC 4861 §6.1.2: all ND messages must have Hop Limit = 255
                let Some(hoplimit) = hoplimit else {
                    debug!("Dropping ICMPv6 message without IPV6_HOPLIMIT ancillary data");
                    continue;
                };
                if hoplimit != 255 {
                    debug!("Dropping ICMPv6 type {} with invalid hop limit {}", buf[0], hoplimit);
                    continue;
                }

                // For AF_INET6 SOCK_RAW IPPROTO_ICMPV6 the kernel strips the IPv6
                // header, so buf[0] is the ICMPv6 type and buf[1] is the code.
                if n < 8 || buf[1] != 0 {
                    continue;
                }

                match buf[0] {
                    133 => {
                        // Router Solicitation
                        if let Some(rs) = parse_rs(&buf[..n], src_ip) {
                            if rs_tx.try_send(rs).is_err() {
                                warn!("RA RS queue full, dropping solicitation from {}", src_ip);
                            }
                        }
                    }
                    134 => {
                        // Router Advertisement
                        let local_ip = state.read().await.link_local;
                        process_ra(&buf[..n], src_ip, local_ip, &cfg, &prefixes, &routers).await;
                    }
                    _ => {}
                }
            }
        }
    }
}

enum RecvResult {
    Packet {
        buf: [u8; 1500],
        n: usize,
        src_ip: Ipv6Addr,
        hoplimit: Option<libc::c_int>,
    },
    WouldBlock,
    Error(std::io::Error),
}

/// Synchronous recvmsg helper. Keeps raw pointers (`msghdr`, `iovec`) out of
/// the async future's state so the listener remains `Send`.
fn recv_icmpv6(fd: libc::c_int) -> RecvResult {
    let mut buf = [0u8; 1500];
    let mut src: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    let mut cmsg_buf = [0u64; 8]; // 8-byte aligned control buffer

    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = &mut src as *mut libc::sockaddr_in6 as *mut libc::c_void;
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = std::mem::size_of_val(&cmsg_buf) as _;

    let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
    if n < 0 {
        let err = std::io::Error::last_os_error();
        return if err.kind() == std::io::ErrorKind::WouldBlock {
            RecvResult::WouldBlock
        } else {
            RecvResult::Error(err)
        };
    }
    RecvResult::Packet {
        buf,
        n: n as usize,
        src_ip: Ipv6Addr::from(src.sin6_addr.s6_addr),
        hoplimit: extract_hoplimit(&msg),
    }
}

/// Parse and validate an ICMPv6 Router Solicitation (RFC 4861 §4.1, radvd process.c:123).
fn parse_rs(buf: &[u8], src_ip: Ipv6Addr) -> Option<RsEvent> {
    if buf.len() < 8 || buf[0] != 133 || buf[1] != 0 {
        return None;
    }

    let mut src_mac: Option<[u8; 6]> = None;
    let mut i = 8usize;
    while i < buf.len() {
        if buf.len() - i < 2 {
            debug!("Dropping RS with trailing garbage");
            return None;
        }
        let opt_type = buf[i];
        let opt_len = buf[i + 1] as usize * 8;
        if opt_len == 0 || i + opt_len > buf.len() {
            debug!("Dropping RS with invalid option length");
            return None;
        }
        // RFC 4861 §4.1: SLLA MUST NOT be included when source is unspecified
        if src_ip.is_unspecified() && opt_type == 1 {
            debug!("Dropping RS with unspecified source and SLLA option");
            return None;
        }
        if opt_type == 1 && opt_len == 8 {
            src_mac = Some(buf[i + 2..i + 8].try_into().unwrap());
        }
        i += opt_len;
    }

    if let Some(mac) = src_mac {
        debug!("RS from {} (SLLA {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x})",
            src_ip, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    }
    Some(RsEvent { src_ip })
}

async fn process_ra(
    buf: &[u8],
    src_ip: Ipv6Addr,
    local_link_local: Option<Ipv6Addr>,
    cfg: &RaConfig,
    prefixes: &SharedPrefixes,
    routers: &SharedRouters,
) {
    if buf.len() < 16 || buf[0] != 134 {
        return;
    }
    // RFC 4861 §6.2.1: RA source must be link-local
    if !is_link_local(src_ip) || local_link_local == Some(src_ip) {
        return;
    }

    // RFC 4861 §6.2.7: detect inconsistent RAs on the same link
    check_ra_consistency(buf, src_ip, cfg);

    let router_lifetime = u16::from_be_bytes([buf[6], buf[7]]);
    let mut learned = Vec::new();
    let mut src_mac: Option<[u8; 6]> = None;

    // Options start at offset 16 (after the 16-byte RA header)
    let mut i = 16usize;
    while i + 2 <= buf.len() {
        let opt_type = buf[i];
        let opt_len = buf[i + 1] as usize * 8;
        if opt_len == 0 || i + opt_len > buf.len() {
            break;
        }

        match (opt_type, opt_len) {
            (3, 32) => {
                // Prefix Information option
                let prefix_len = buf[i + 2];
                let valid_lt = u32::from_be_bytes(buf[i + 4..i + 8].try_into().unwrap());
                let pref_lt = u32::from_be_bytes(buf[i + 8..i + 12].try_into().unwrap());
                let prefix_bytes: [u8; 16] = buf[i + 16..i + 32].try_into().unwrap();
                let prefix = Ipv6Addr::from(prefix_bytes);

                // Skip link-local and loopback prefixes
                if !prefix.is_loopback() && !is_link_local(prefix) {
                    learned.push(LearnedPrefix {
                        prefix,
                        prefix_len,
                        valid_lifetime: valid_lt,
                        preferred_lifetime: pref_lt,
                        learned_at: std::time::Instant::now(),
                    });
                    debug!("Learned prefix {}/{} from upstream RA", prefix, prefix_len);
                }
            }
            (1, 8) => {
                // Source Link-Layer Address option (Ethernet)
                src_mac = Some(buf[i + 2..i + 8].try_into().unwrap());
            }
            _ => {}
        }

        i += opt_len;
    }

    if !learned.is_empty() {
        let mut p = prefixes.write().await;
        for lp in learned {
            if let Some(existing) = p.iter_mut().find(|x| x.prefix == lp.prefix) {
                *existing = lp;
            } else {
                info!("New IPv6 prefix learned: {}/{}", lp.prefix, lp.prefix_len);
                p.push(lp);
            }
        }
    }

    // Only track routers that currently advertise a non-zero default lifetime
    if router_lifetime > 0 {
        if let Some(mac) = src_mac {
            let mut r = routers.write().await;
            if let Some(existing) = r.iter_mut().find(|x| x.link_local == src_ip) {
                existing.mac = mac;
                existing.last_seen = std::time::Instant::now();
            } else {
                info!("Upstream IPv6 router detected: {} ({:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x})",
                    src_ip, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
                r.push(UpstreamRouter {
                    link_local: src_ip,
                    mac,
                    last_seen: std::time::Instant::now(),
                });
            }
        }
    }
}

/// RFC 4861 §6.2.7 / radvd process.c:209-407: collect warnings when another
/// router on the link advertises parameters inconsistent with our config.
fn check_ra_consistency(buf: &[u8], src_ip: Ipv6Addr, cfg: &RaConfig) {
    for issue in ra_consistency_issues(buf, cfg) {
        warn!("{} (from {})", issue, src_ip);
    }
}

fn ra_consistency_issues(buf: &[u8], cfg: &RaConfig) -> Vec<String> {
    let mut issues = Vec::new();
    if buf.len() < 16 || buf[0] != 134 {
        return issues;
    }
    let cur_hop = buf[4];
    let flags = buf[5];
    let reachable = u32::from_be_bytes(buf[8..12].try_into().unwrap());
    let retrans = u32::from_be_bytes(buf[12..16].try_into().unwrap());

    if cur_hop != 0 && cfg.cur_hop_limit != 0 && cur_hop != cfg.cur_hop_limit {
        issues.push(format!("AdvCurHopLimit {} disagrees with {}", cur_hop, cfg.cur_hop_limit));
    }
    if (flags & 0x80) != 0 && !cfg.managed {
        issues.push("AdvManagedFlag disagrees with our M=0".into());
    }
    if (flags & 0x40) != 0 && !cfg.other {
        issues.push("AdvOtherConfigFlag disagrees with our O=0".into());
    }
    if reachable != 0 && cfg.reachable_time != 0 && reachable != cfg.reachable_time {
        issues.push(format!("AdvReachableTime {} disagrees with {}", reachable, cfg.reachable_time));
    }
    if retrans != 0 && cfg.retrans_timer != 0 && retrans != cfg.retrans_timer {
        issues.push(format!("AdvRetransTimer {} disagrees with {}", retrans, cfg.retrans_timer));
    }
    // Default router preference is intentionally not checked (radvd process.c:229).

    let mut i = 16usize;
    while i + 2 <= buf.len() {
        let opt_type = buf[i];
        let opt_len = buf[i + 1] as usize * 8;
        if opt_len == 0 || i + opt_len > buf.len() {
            break;
        }
        let opt = &buf[i..i + opt_len];
        match opt_type {
            5 if opt.len() >= 8 => {
                let mtu = u32::from_be_bytes(opt[4..8].try_into().unwrap());
                if let Some(ours) = cfg.link_mtu {
                    if mtu != ours {
                        issues.push(format!("AdvLinkMTU {} disagrees with {}", mtu, ours));
                    }
                }
            }
            3 if opt.len() >= 32 => {
                let valid = u32::from_be_bytes(opt[4..8].try_into().unwrap());
                let pref = u32::from_be_bytes(opt[8..12].try_into().unwrap());
                if !cfg.prefix.decrement_lifetimes {
                    if valid != cfg.prefix.valid_lifetime {
                        issues.push(format!("AdvValidLifetime {} disagrees with {}", valid, cfg.prefix.valid_lifetime));
                    }
                    if pref != cfg.prefix.preferred_lifetime {
                        issues.push(format!("AdvPreferredLifetime {} disagrees with {}", pref, cfg.prefix.preferred_lifetime));
                    }
                }
            }
            25 => {
                // RFC 8106 §5.1: len >= 3 and odd (1 + 2 * N)
                if opt.len() >= 8 && opt[1] >= 3 && opt[1] % 2 == 1 {
                    for addr in opt[8..].chunks_exact(16) {
                        let ip = Ipv6Addr::from(<[u8; 16]>::try_from(addr).unwrap());
                        if !cfg.rdnss.contains(&ip) {
                            issues.push(format!("RDNSS address {} is not advertised by us", ip));
                        }
                    }
                } else {
                    issues.push(format!("invalid RDNSS option length {}", opt[1]));
                }
            }
            ND_OPT_DNSSL_INFORMATION if opt.len() >= 8 => {
                for suffix in parse_dnssl_suffixes(&opt[8..]) {
                    if !cfg.dnssl.iter().any(|s| s.trim_end_matches('.') == suffix) {
                        issues.push(format!("DNSSL suffix {} is not advertised by us", suffix));
                    }
                }
            }
            2 | 4 => issues.push(format!("invalid option {} in RA", opt_type)),
            ND_OPT_ROUTE_INFORMATION | 1 | 38 | 37 => {}
            _ => debug!("unknown RA option {} (ignored)", opt_type),
        }
        i += opt_len;
    }
    issues
}

/// Decode RFC 1035 §3.1 uncompressed domain names from a DNSSL option body.
fn parse_dnssl_suffixes(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut labels: Vec<String> = Vec::new();
    let mut i = 0usize;
    while i < data.len() {
        let len = data[i] as usize;
        i += 1;
        if len == 0 {
            if !labels.is_empty() {
                out.push(labels.join("."));
                labels.clear();
            }
            continue;
        }
        if i + len > data.len() {
            break;
        }
        match std::str::from_utf8(&data[i..i + len]) {
            Ok(s) => labels.push(s.to_string()),
            Err(_) => break,
        }
        i += len;
    }
    out
}

fn extract_hoplimit(msg: &libc::msghdr) -> Option<libc::c_int> {
    let mut cmsg = unsafe { libc::CMSG_FIRSTHDR(msg) };
    while !cmsg.is_null() {
        unsafe {
            if (*cmsg).cmsg_level == libc::IPPROTO_IPV6
                && (*cmsg).cmsg_type == libc::IPV6_HOPLIMIT
                && (*cmsg).cmsg_len >= libc::CMSG_LEN(4) as _
            {
                return Some(*(libc::CMSG_DATA(cmsg) as *const libc::c_int));
            }
            cmsg = libc::CMSG_NXTHDR(msg, cmsg);
        }
    }
    None
}

fn is_link_local(ip: Ipv6Addr) -> bool {
    ip.octets()[0] == 0xfe && (ip.octets()[1] & 0xc0) == 0x80
}

#[cfg(target_os = "linux")]
fn bind_to_device_v6_fd(fd: libc::c_int, iface: &str) -> Result<()> {
    let iface_cstr = std::ffi::CString::new(iface)?;
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            iface_cstr.as_ptr() as *const libc::c_void,
            iface_cstr.as_bytes().len() as libc::socklen_t,
        )
    };
    if ret != 0 {
        bail!("SO_BINDTODEVICE {}: {}", iface, std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn bind_to_device_v6_fd(_fd: libc::c_int, _iface: &str) -> Result<()> {
    Ok(())
}

fn set_recv_hoplimit_v6(fd: libc::c_int) -> Result<()> {
    let val: libc::c_int = 1;
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_RECVHOPLIMIT,
            &val as *const _ as *const libc::c_void,
            std::mem::size_of_val(&val) as libc::socklen_t,
        )
    };
    if ret != 0 {
        bail!("IPV6_RECVHOPLIMIT: {}", std::io::Error::last_os_error());
    }
    Ok(())
}

fn set_multicast_loop_v6(fd: libc::c_int, enable: bool) -> Result<()> {
    let val: libc::c_int = if enable { 1 } else { 0 };
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_MULTICAST_LOOP,
            &val as *const _ as *const libc::c_void,
            std::mem::size_of_val(&val) as libc::socklen_t,
        )
    };
    if ret != 0 {
        bail!("IPV6_MULTICAST_LOOP: {}", std::io::Error::last_os_error());
    }
    Ok(())
}

fn join_multicast_v6_fd(fd: libc::c_int, iface: &str, group: &str) -> Result<()> {
    let idx = crate::dhcp::v4::pool::get_iface_index_pub(iface)?;
    let group: Ipv6Addr = group.parse()?;
    let mreq = libc::ipv6_mreq {
        ipv6mr_multiaddr: libc::in6_addr { s6_addr: group.octets() },
        // Android (bionic): i32; Linux (glibc/musl): u32 — let type inference pick the right one
        ipv6mr_interface: idx as _,
    };
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_ADD_MEMBERSHIP,
            &mreq as *const _ as *const libc::c_void,
            std::mem::size_of_val(&mreq) as libc::socklen_t,
        )
    };
    if ret != 0 {
        let err = std::io::Error::last_os_error();
        // Another process (e.g. radvd) may already own the membership
        if err.raw_os_error() != Some(libc::EADDRINUSE) {
            bail!("IPV6_ADD_MEMBERSHIP {}: {}", group, err);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_rs_with_slla() {
        let mut buf = vec![133u8, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let rs = parse_rs(&buf, "fe80::1234".parse().unwrap()).unwrap();
        assert_eq!(rs.src_ip, "fe80::1234".parse::<Ipv6Addr>().unwrap());

        // Unspecified source with SLLA is invalid (RFC 4861 §4.1)
        assert!(parse_rs(&buf, Ipv6Addr::UNSPECIFIED).is_none());

        // Unspecified source without SLLA is valid (triggers multicast RA)
        buf.truncate(8);
        assert!(parse_rs(&buf, Ipv6Addr::UNSPECIFIED).is_some());
    }

    #[test]
    fn parse_rs_rejects_malformed_options() {
        let buf = vec![133u8, 0, 0, 0, 0, 0, 0, 0, 1, 2, 0, 0]; // option claims 16 bytes, only 4 left
        assert!(parse_rs(&buf, "fe80::1".parse().unwrap()).is_none());

        let buf = vec![133u8, 0, 0, 0, 0, 0, 0, 0, 1, 0]; // zero length
        assert!(parse_rs(&buf, "fe80::1".parse().unwrap()).is_none());

        let buf = vec![133u8, 0, 0, 0, 0, 0, 0, 0, 99]; // trailing garbage
        assert!(parse_rs(&buf, "fe80::1".parse().unwrap()).is_none());
    }

    fn test_cfg() -> RaConfig {
        RaConfig {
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
            rdnss: vec!["fd00::2".parse().unwrap()],
            dns_lifetime: None,
            flush_rdnss_on_exit: false,
            dnssl: vec!["corp.example".into()],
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
        }
    }

    #[test]
    fn ra_consistency_detects_parameter_mismatches() {
        let mut ra = vec![134u8, 0, 0, 0, 128, 0xC8, 0x07, 0x08]; // cur_hop=128, M=1, O=1, Prf=High, lt=1800
        ra.extend_from_slice(&30_000u32.to_be_bytes()); // reachable
        ra.extend_from_slice(&1_000u32.to_be_bytes());  // retrans
        // MTU option (1400)
        ra.extend_from_slice(&[5, 1, 0, 0]);
        ra.extend_from_slice(&1400u32.to_be_bytes());
        // Prefix option (valid=86400, pref=14400)
        ra.extend_from_slice(&[3, 4, 64, 0xc0]);
        ra.extend_from_slice(&86400u32.to_be_bytes());
        ra.extend_from_slice(&14400u32.to_be_bytes());
        ra.extend_from_slice(&[0u8; 4]);
        ra.extend_from_slice(&"2001:db8::".parse::<Ipv6Addr>().unwrap().octets());
        // RDNSS with fd00::9 (not in our cfg.rdnss)
        ra.extend_from_slice(&[25, 3, 0, 0]);
        ra.extend_from_slice(&1800u32.to_be_bytes());
        ra.extend_from_slice(&"fd00::9".parse::<Ipv6Addr>().unwrap().octets());
        // DNSSL with "other.example" (not in our cfg.dnssl)
        let mut dnssl = vec![31, 0, 0, 0];
        dnssl.extend_from_slice(&1800u32.to_be_bytes());
        dnssl.extend_from_slice(b"\x05other\x07example\x00");
        dnssl.resize((dnssl.len() + 7) / 8 * 8, 0);
        dnssl[1] = (dnssl.len() / 8) as u8;
        ra.extend_from_slice(&dnssl);

        let mut cfg = test_cfg();
        cfg.link_mtu = Some(1500);
        cfg.reachable_time = 12_345;
        cfg.retrans_timer = 500;
        let issues = ra_consistency_issues(&ra, &cfg);
        assert!(issues.iter().any(|s| s.contains("AdvCurHopLimit")));
        assert!(issues.iter().any(|s| s.contains("AdvManagedFlag")));
        assert!(issues.iter().any(|s| s.contains("AdvReachableTime")));
        assert!(issues.iter().any(|s| s.contains("AdvRetransTimer")));
        assert!(issues.iter().any(|s| s.contains("AdvLinkMTU")));
        assert!(issues.iter().any(|s| s.contains("RDNSS address fd00::9")));
        assert!(issues.iter().any(|s| s.contains("DNSSL suffix other.example")));
        // Prefix lifetimes match cfg defaults -> no prefix lifetime warnings
        assert!(!issues.iter().any(|s| s.contains("AdvValidLifetime")));
        assert!(!issues.iter().any(|s| s.contains("AdvPreferredLifetime")));
        // Route option is intentionally not checked
        ra.extend_from_slice(&[24, 1, 0, 0x18, 0, 0, 0, 0]);
        assert_eq!(ra_consistency_issues(&ra, &cfg).len(), issues.len());
    }
}
