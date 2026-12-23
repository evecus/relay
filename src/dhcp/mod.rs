pub mod ra;
pub mod v4;
pub mod v6;

use crate::config::DhcpConfig;
use crate::dns::hosts::DynamicHosts;
use std::sync::Arc;
use tracing::info;

/// 持有 v4/v6 子任务句柄，支持精确 abort（用于运行时热更新场景，见
/// [`crate::runtime::RuntimeHandle`]）。之所以需要专门的句柄类型而不是把
/// 子任务包进一个 `join_all` future 整体返回：那样的话 abort 外层 future
/// 并不会连带 abort 内部 `tokio::spawn` 出来的子任务，会导致旧的
/// raw socket / 网卡监听持续占用。
///
/// RA 配置已独立为顶层 `ra:` 段，由 [`ra::serve_abortable`] 单独管理。
pub struct AbortableDhcpServices {
    handles: Vec<tokio::task::JoinHandle<()>>,
}

impl AbortableDhcpServices {
    pub fn abort(&self) {
        for h in &self.handles {
            h.abort();
        }
    }
}

/// 启动 DHCPv4 / DHCPv6（按配置启用与否），返回可统一 abort 的句柄集合。
/// 若两者都未启用，返回一个空句柄集合（abort() 是 no-op）。
pub async fn serve_abortable(
    config: DhcpConfig,
    dynamic_hosts: Arc<DynamicHosts>,
) -> AbortableDhcpServices {
    let mut handles = Vec::new();

    if config.v4.as_ref().map(|c| c.enable).unwrap_or(false) {
        let cfg = config.v4.clone().unwrap();
        let hosts = dynamic_hosts.clone();
        info!("Starting DHCPv4 on interface {}", cfg.interface);
        handles.push(tokio::spawn(async move {
            if let Err(e) = v4::server::serve(cfg, hosts).await {
                tracing::error!("DHCPv4 server error: {}", e);
            }
        }));
    }

    if config.v6.as_ref().map(|c| c.enable).unwrap_or(false) {
        let cfg = config.v6.clone().unwrap();
        let hosts = dynamic_hosts.clone();
        info!("Starting DHCPv6 on interface {}", cfg.interface);
        handles.push(tokio::spawn(async move {
            if let Err(e) = v6::server::serve(cfg, hosts).await {
                tracing::error!("DHCPv6 server error: {}", e);
            }
        }));
    }

    if handles.is_empty() {
        info!("No DHCP services enabled");
    }

    AbortableDhcpServices { handles }
}

