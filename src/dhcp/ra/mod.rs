pub mod builder;
pub mod listener;
pub mod netlink;
pub mod sender;

use crate::config::RaConfig;
use tracing::info;

/// 持有 RA 子任务句柄，支持精确 abort（用于运行时热更新场景）。
/// abort 会触发 `FinalRaGuard` 的 Drop，发送 Router Lifetime = 0 的 final RA。
pub struct AbortableRaService {
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl AbortableRaService {
    pub fn abort(&self) {
        if let Some(h) = &self.handle {
            h.abort();
        }
    }
}

/// 按顶层 `ra:` 配置启动 RA 守护进程；未启用或配置为 None 时返回空句柄。
pub async fn serve_abortable(cfg: Option<RaConfig>) -> AbortableRaService {
    let handle = cfg.and_then(|cfg| {
        if !cfg.enable {
            return None;
        }
        info!("Starting RA daemon on interface {}", cfg.interface);
        Some(tokio::spawn(async move {
            if let Err(e) = sender::serve(cfg).await {
                tracing::error!("RA daemon error: {}", e);
            }
        }))
    });
    AbortableRaService { handle }
}
