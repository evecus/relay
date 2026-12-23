//! Track interface link-local address, MTU, and link status via rtnetlink
//! (RTMGRP_LINK | RTMGRP_IPV6_IFADDR), matching radvd's netlink.c behaviour.

use anyhow::{bail, Result};
use std::net::Ipv6Addr;
use std::os::fd::{FromRawFd, OwnedFd};
use std::sync::Arc;
use tokio::io::unix::AsyncFd;
use tokio::sync::RwLock;
use tracing::{debug, info, warn};

#[derive(Debug, Clone, Copy)]
pub struct InterfaceState {
    pub link_local: Option<Ipv6Addr>,
    pub mac: [u8; 6],
    pub mtu: u32,
    pub up: bool,
}

pub type SharedIfState = Arc<RwLock<InterfaceState>>;

/// Read the current interface state from sysfs and /proc/net/if_inet6.
pub fn read_iface_state(iface: &str) -> Result<InterfaceState> {
    let mac_str = std::fs::read_to_string(format!("/sys/class/net/{}/address", iface))?;
    let parts: Vec<u8> = mac_str.trim().split(':')
        .map(|x| u8::from_str_radix(x, 16))
        .collect::<std::result::Result<_, _>>()?;
    if parts.len() != 6 {
        bail!("Invalid MAC on {}: {}", iface, mac_str.trim());
    }
    let mac: [u8; 6] = parts.try_into().unwrap();

    let mtu: u32 = std::fs::read_to_string(format!("/sys/class/net/{}/mtu", iface))?
        .trim().parse().unwrap_or(1500);
    let flags: u32 = std::fs::read_to_string(format!("/sys/class/net/{}/flags", iface))
        .ok()
        .and_then(|s| u32::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok())
        .unwrap_or(0);
    // sysfs `flags` is netdev->flags (no dynamic IFF_RUNNING); combine with
    // operstate, which reflects the carrier/link state.
    const IFF_UP: u32 = 0x1;
    let operstate = std::fs::read_to_string(format!("/sys/class/net/{}/operstate", iface))
        .unwrap_or_else(|_| "up".into());
    let oper_up = matches!(operstate.trim(), "up" | "unknown");
    let up = (flags & IFF_UP) != 0 && oper_up;

    let link_local = read_link_local(iface);
    Ok(InterfaceState { link_local, mac, mtu, up })
}

fn read_link_local(iface: &str) -> Option<Ipv6Addr> {
    let content = std::fs::read_to_string("/proc/net/if_inet6").ok()?;
    for line in content.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() != 6 || parts[5] != iface {
            continue;
        }
        // scope 0x20 = link-local
        if u8::from_str_radix(parts[3], 16).unwrap_or(0) != 0x20 {
            continue;
        }
        let hex = parts[0];
        if hex.len() != 32 {
            continue;
        }
        let mut bytes = [0u8; 16];
        for i in 0..16 {
            bytes[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
        }
        return Some(Ipv6Addr::from(bytes));
    }
    None
}

/// Watch rtnetlink for link/address changes on `iface` and refresh `state`.
pub async fn watch_interface(iface: &str, ifindex: i32, state: SharedIfState) -> Result<()> {
    let fd = unsafe {
        libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE)
    };
    if fd < 0 {
        bail!("socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE): {}", std::io::Error::last_os_error());
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL, 0);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            bail!("fcntl(O_NONBLOCK): {}", std::io::Error::last_os_error());
        }
    }
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as u16;
    addr.nl_groups = (libc::RTMGRP_LINK | libc::RTMGRP_IPV6_IFADDR) as u32;
    if unsafe {
        libc::bind(
            fd,
            &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    } != 0 {
        bail!("bind(AF_NETLINK): {}", std::io::Error::last_os_error());
    }

    // SAFETY: freshly created, owned non-blocking netlink fd not registered elsewhere
    let async_fd = unsafe { AsyncFd::register(owned) }?;
    info!("RA netlink watcher started on {} (ifindex {})", iface, ifindex);

    loop {
        let mut guard = async_fd.readable().await?;
        for (msg_type, event_ifindex) in recv_netlink_events(fd) {
            if event_ifindex != ifindex {
                continue;
            }
            let new_state = match read_iface_state(iface) {
                Ok(s) => s,
                Err(e) => {
                    debug!("RA netlink: cannot read {} state: {}", iface, e);
                    InterfaceState { up: false, ..*state.read().await }
                }
            };
            let mut cur = state.write().await;
            if cur.mtu != new_state.mtu {
                info!("RA netlink: {} MTU changed {} -> {}", iface, cur.mtu, new_state.mtu);
            }
            if cur.up != new_state.up {
                info!("RA netlink: {} link {}", iface, if new_state.up { "up" } else { "down" });
            }
            if cur.link_local != new_state.link_local {
                match new_state.link_local {
                    Some(ip) => info!("RA netlink: {} link-local changed to {}", iface, ip),
                    None => warn!("RA netlink: {} lost its link-local address", iface),
                }
            }
            *cur = new_state;
            debug!("RA netlink event type={} on {}", msg_type, iface);
        }
        guard.clear_ready();
    }
}

/// Synchronous recv helper: returns (nlmsg_type, ifindex) pairs without
/// leaving raw pointers across an await point.
fn recv_netlink_events(fd: libc::c_int) -> Vec<(u16, i32)> {
    let mut buf = [0u8; 8192];
    let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
    if n <= 0 {
        return Vec::new();
    }
    let len = n as usize;
    let mut offset = 0usize;
    let mut events = Vec::new();
    const NLMSG_ALIGNTO: usize = 4;
    let nlmsg_align = |l: usize| (l + NLMSG_ALIGNTO - 1) & !(NLMSG_ALIGNTO - 1);

    while offset + std::mem::size_of::<libc::nlmsghdr>() <= len {
        let hdr = unsafe {
            std::ptr::read_unaligned(buf.as_ptr().add(offset) as *const libc::nlmsghdr)
        };
        if hdr.nlmsg_len < std::mem::size_of::<libc::nlmsghdr>() as u32 {
            break;
        }
        let payload = offset + std::mem::size_of::<libc::nlmsghdr>();
        let msg_type = hdr.nlmsg_type;
        let ifindex = match msg_type {
            libc::RTM_NEWLINK | libc::RTM_DELLINK | libc::RTM_SETLINK
                if payload + std::mem::size_of::<libc::ifinfomsg>() <= len =>
            {
                unsafe {
                    std::ptr::read_unaligned(buf.as_ptr().add(payload) as *const libc::ifinfomsg)
                }.ifi_index as i32
            }
            libc::RTM_NEWADDR | libc::RTM_DELADDR
                if payload + std::mem::size_of::<libc::ifaddrmsg>() <= len =>
            {
                unsafe {
                    std::ptr::read_unaligned(buf.as_ptr().add(payload) as *const libc::ifaddrmsg)
                }.ifa_index as i32
            }
            _ => -1,
        };
        events.push((msg_type, ifindex));
        let step = nlmsg_align(hdr.nlmsg_len as usize);
        if step == 0 || offset + step > len {
            break;
        }
        offset += step;
    }
    events
}
