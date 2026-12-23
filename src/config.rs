//! 配置定义（YAML，mihomo DNS 风格）。
//!
//! 用户写的 YAML 格式由 `ConfigYaml` 反序列化，再通过 `into_config()`
//! 规范化为 `Config`（router/run 用的结构）。规范化包括：
//!   - `rules` 的数组 key（`[a, b]: ...`）展开为多个独立名字指向同一 group
//!   - `nameserver` 转为 "default" group
//!   - `rulesets` 的 map / list 两种写法统一为 `Vec<RulesetEntry>`
//!   - `default-nameserver` 解析为 `Vec<SocketAddr>`（必须 IP 字面量）

use anyhow::{bail, Context, Result};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::PathBuf;

// ============================================================
// IP 策略
// ============================================================

/// Controls which IP address families are queried and returned.
#[derive(Debug, Clone, Deserialize, Serialize, Default, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum IpStrategy {
    /// Query both A and AAAA, return whatever the upstream returns (default).
    #[default]
    Default,
    /// Only query A records. AAAA queries receive an empty NOERROR response.
    OnlyIpv4,
    /// Only query AAAA records. A queries receive an empty NOERROR response.
    OnlyIpv6,
    /// Query both A and AAAA, but move A records before AAAA in the answer section.
    PreferIpv4,
    /// Query both A and AAAA, but move AAAA records before A in the answer section.
    PreferIpv6,
}

// ============================================================
// 日志等级
// ============================================================

#[derive(Debug, Clone, Copy, Deserialize, Serialize, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Off,
    Error,
    Warn,
    #[default]
    Info,
    Debug,
}

impl LogLevel {
    pub fn as_filter(&self) -> &'static str {
        match self {
            LogLevel::Off => "off",
            LogLevel::Error => "error",
            LogLevel::Warn => "warn",
            LogLevel::Info => "info",
            LogLevel::Debug => "debug",
        }
    }
}

// ============================================================
// 上游选择策略
// ============================================================

#[derive(Debug, Clone, Deserialize, Serialize, Default, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum Strategy {
    #[default]
    RoundRobin,
    Fastest,
}

// ============================================================
// 规范化后的上游组（router 用）
// ============================================================

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct UpstreamGroup {
    /// Server URLs: udp://, tcp://, tls://, https://, quic://, dhcp://iface,
    /// rcode://refused | nxdomain | servfail | succeed
    pub servers: Vec<String>,

    #[serde(default)]
    pub strategy: Strategy,

    /// 是否跳过 TLS 证书验证（DoT/DoH/DoQ）。默认 false。
    #[serde(default)]
    pub insecure: bool,

    /// EDNS Client Subnet (RFC 7871)，格式如 "1.2.3.0/24" 或 "2001:db8::/32"。
    #[serde(default)]
    pub client_subnet: Option<String>,
}

// ============================================================
// 规则集条目（规范化后）
// ============================================================

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct RulesetEntry {
    pub path: PathBuf,
    pub upstream: String,
}

// ============================================================
// 规范化后的 Config（router/run 用）
// ============================================================

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct Config {
    #[serde(default = "default_log_level")]
    pub log_level: LogLevel,
    pub listen: SocketAddr,
    #[serde(default)]
    pub manage_resolv_conf: bool,
    #[serde(default)]
    pub strategy: IpStrategy,

    /// 解析上游 DNS 服务器域名用的递归 DNS（已解析为 SocketAddr，UDP/53）。
    /// 空 Vec 表示用系统 resolver（仅 manage_resolv_conf=false 时安全）。
    #[serde(default)]
    pub default_nameserver: Vec<SocketAddr>,

    /// 所有上游组，包含 "default"（来自 nameserver）。
    pub groups: IndexMap<String, UpstreamGroup>,

    /// 规则集列表（按顺序匹配，首个命中生效）。
    #[serde(default)]
    pub rulesets: Vec<RulesetEntry>,

    #[serde(default)]
    pub hosts: IndexMap<String, std::net::IpAddr>,
    #[serde(default)]
    pub cache: CacheConfig,
    pub firewall: Option<FirewallConfig>,
    #[serde(default)]
    pub dhcp: DhcpConfig,
    /// IPv6 Router Advertisement（顶层独立配置，与 dhcp 平级）
    #[serde(default)]
    pub ra: Option<RaConfig>,
    #[serde(default)]
    pub web: WebConfig,
}

// ============================================================
// YAML 反序列化结构（用户写的格式）
// ============================================================

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct ConfigYaml {
    #[serde(default = "default_log_level")]
    pub log_level: LogLevel,

    pub listen: SocketAddr,

    #[serde(default)]
    pub manage_resolv_conf: bool,

    #[serde(default)]
    pub strategy: IpStrategy,

    /// 解析上游 DNS 服务器域名用的递归 DNS。
    /// 必须是 IP 字面量（不带协议前缀），默认端口 53。
    #[serde(default)]
    pub default_nameserver: Vec<String>,

    /// 保底 DNS（走完 rules 后用）。简写：list of url；完整写法见 UpstreamGroupSerde。
    pub nameserver: UpstreamGroupSerde,

    /// 命名上游组（被 rulesets 引用）。
    /// 支持 String key 或 [a, b] 数组 key（展开为多个别名共享同一 group）。
    #[serde(default)]
    pub rules: IndexMap<RuleKey, UpstreamGroupSerde>,

    /// 域名规则集 → 上游组。
    /// 支持 map（1:1）或 list（多对一）两种写法。
    #[serde(default)]
    pub rulesets: RulesetsSerde,

    #[serde(default)]
    pub hosts: IndexMap<String, std::net::IpAddr>,

    #[serde(default)]
    pub cache: CacheConfig,

    pub firewall: Option<FirewallConfig>,

    #[serde(default)]
    pub dhcp: DhcpConfig,

    /// IPv6 Router Advertisement（顶层 `ra:` 段）
    #[serde(default)]
    pub ra: Option<RaConfig>,

    #[serde(default)]
    pub web: WebConfig,
}

fn default_log_level() -> LogLevel {
    LogLevel::Info
}

/// 上游组的两种写法：简写（list of url）或完整对象。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub enum UpstreamGroupSerde {
    Simple(Vec<String>),
    Full(UpstreamGroup),
}

impl UpstreamGroupSerde {
    fn into_group(self) -> Result<UpstreamGroup> {
        match self {
            UpstreamGroupSerde::Simple(servers) => Ok(UpstreamGroup {
                servers,
                strategy: Strategy::default(),
                insecure: false,
                client_subnet: None,
            }),
            UpstreamGroupSerde::Full(g) => Ok(g),
        }
    }
}

/// rules 的 key：单个名字或数组（多个别名）。
#[derive(Debug, Clone, Deserialize, Serialize, Eq, PartialEq, Hash)]
#[serde(untagged)]
pub enum RuleKey {
    Single(String),
    Multi(Vec<String>),
}

/// rulesets 的两种写法：map（1:1）或 list（多对一）。
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub enum RulesetsSerde {
    /// 简写：map of upstream_name → path
    Map(IndexMap<String, PathBuf>),
    /// 完整：list of {path, upstream}
    List(Vec<RulesetEntry>),
}

impl Default for RulesetsSerde {
    fn default() -> Self {
        RulesetsSerde::Map(IndexMap::new())
    }
}

// ============================================================
// Cache / Firewall 配置（不变）
// ============================================================

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct CacheConfig {
    #[serde(default = "default_cache_enable")]
    pub enable: bool,
    #[serde(default = "default_cache_size")]
    pub size: usize,
    #[serde(default = "default_min_ttl")]
    pub min_ttl: u32,
    #[serde(default = "default_max_ttl")]
    pub max_ttl: u32,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            enable: true,
            size: 4096,
            min_ttl: 60,
            max_ttl: 86400,
        }
    }
}

fn default_cache_enable() -> bool {
    true
}
fn default_cache_size() -> usize {
    4096
}
fn default_min_ttl() -> u32 {
    60
}
fn default_max_ttl() -> u32 {
    86400
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct FirewallConfig {
    #[serde(default)]
    pub enable: bool,
    #[serde(default = "default_backend")]
    pub backend: String,
    #[serde(default = "default_true")]
    pub localhost_hijack: bool,
    #[serde(default)]
    pub lan_hijack: bool,
    pub lan_cidr: Option<String>,
    pub lan_interface: Option<String>,
    /// relay 自身发往上游的 DNS socket 所打的 fwmark（SO_MARK）。
    /// 防火墙对带此 mark 的流量放行（防回环），其它进程（包括 root）的 53 流量照常劫持。
    #[serde(default = "default_fwmark")]
    pub fwmark: u32,
}

fn default_fwmark() -> u32 {
    crate::sockmark::DEFAULT_FWMARK
}

fn default_backend() -> String {
    "auto".into()
}
fn default_true() -> bool {
    true
}

// ============================================================
// Config 加载与规范化
// ============================================================

impl Config {
    pub fn load(path: &std::path::Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("Failed to read config {}: {}", path.display(), e))?;
        let mut root: serde_yaml::Mapping = serde_yaml::from_str(&text)
            .map_err(|e| anyhow::anyhow!("Failed to parse YAML config: {}", e))?;
        // 兼容旧格式：RA 配置从 dhcp.ra 迁移到顶层 ra:，避免旧配置静默失效。
        if let Some(serde_yaml::Value::Mapping(mut dhcp)) = root.remove("dhcp") {
            if let Some(legacy_ra) = dhcp.remove("ra") {
                if root.get("ra").is_none() {
                    tracing::warn!("Config 'dhcp.ra' is deprecated; migrated to top-level 'ra:'");
                    root.insert("ra".into(), legacy_ra);
                } else {
                    tracing::warn!(
                        "Config 'dhcp.ra' is deprecated and ignored (top-level 'ra:' takes precedence)"
                    );
                }
            }
            root.insert("dhcp".into(), serde_yaml::Value::Mapping(dhcp));
        }
        let yaml: ConfigYaml = serde_yaml::from_value(serde_yaml::Value::Mapping(root))
            .map_err(|e| anyhow::anyhow!("Failed to parse YAML config: {}", e))?;
        let config = yaml.into_config()?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        // 必须有 "default" group（来自 nameserver）
        if !self.groups.contains_key("default") {
            bail!("Config must have 'nameserver' section (becomes default group)");
        }

        // resolv.conf 只支持 bare IP，manage-resolv-conf 仅在 port 53 时有效
        let port = self.listen.port();
        if self.manage_resolv_conf && port != 53 {
            bail!(
                "manage-resolv-conf=true requires listen port 53, \
                 because /etc/resolv.conf does not support custom ports. \
                 Listening on port {} — set manage-resolv-conf=false or change listen to port 53.",
                port
            );
        }

        // 如果启用 firewall + manage_resolv_conf，default_nameserver 不能为空
        // （否则上游域名无法解析，且系统 resolver 指向自己会循环）
        let firewall_enabled = self.firewall.as_ref().map(|f| f.enable).unwrap_or(false);
        if (firewall_enabled || self.manage_resolv_conf) && self.default_nameserver.is_empty() {
            // 检查是否有域名形式的上游
            let has_domain_upstream = self.groups.values().any(|g| {
                g.servers.iter().any(|s| {
                    s.starts_with("tls://") || s.starts_with("https://") || s.starts_with("quic://")
                }) && g.servers.iter().any(|s| {
                    let host = s.split("://").nth(1).unwrap_or("");
                    let host = host.split('/').next().unwrap_or("");
                    let host = host.split(':').next().unwrap_or("");
                    host.parse::<std::net::IpAddr>().is_err()
                })
            });
            if has_domain_upstream {
                bail!(
                    "default-nameserver is required when manage-resolv-conf or firewall is enabled \
                     and upstreams contain domain names (tls://, https://, quic://). \
                     Without it, resolving upstream domains would loop back to relay itself."
                );
            }
        }

        // 校验 rulesets 引用的 upstream 存在
        for entry in &self.rulesets {
            if !self.groups.contains_key(&entry.upstream) {
                bail!(
                    "ruleset '{}' references unknown upstream group '{}'",
                    entry.path.display(),
                    entry.upstream
                );
            }
        }

        // Web 面板：若启用 auth 必须提供 password_hash
        if self.web.enable && self.web.auth.enable {
            if self.web.auth.password_hash.is_empty() {
                bail!(
                    "web.auth.enable=true but web.auth.password-hash is empty. \
                     Generate one with: relay hash-password"
                );
            }
            if self.web.auth.username.is_empty() {
                bail!("web.auth.enable=true but web.auth.username is empty");
            }
        }
        if self.web.enable && self.web.query_log_size == 0 {
            bail!("web.query-log-size must be > 0");
        }

        Ok(())
    }
}

impl ConfigYaml {
    fn into_config(self) -> Result<Config> {
        // 1. default_nameserver 解析为 SocketAddr（必须 IP 字面量）
        let default_ns = self
            .default_nameserver
            .iter()
            .map(|s| parse_default_nameserver(s))
            .collect::<Result<Vec<_>>>()?;

        // 2. nameserver 转为 "default" group
        let default_group = self.nameserver.into_group()?;
        let mut groups = IndexMap::new();
        groups.insert("default".to_string(), default_group);

        // 3. rules 展开（数组 key → 多个 String key）
        for (key, group_serde) in self.rules {
            let group = group_serde.into_group()?;
            match key {
                RuleKey::Single(name) => {
                    if groups.contains_key(&name) {
                        bail!("duplicate upstream group name: {}", name);
                    }
                    groups.insert(name, group);
                }
                RuleKey::Multi(names) => {
                    if names.is_empty() {
                        bail!("rules has empty array key");
                    }
                    for name in names {
                        if groups.contains_key(&name) {
                            bail!("duplicate upstream group name: {}", name);
                        }
                        groups.insert(name.clone(), group.clone());
                    }
                }
            }
        }

        // 4. rulesets 规范化
        let rulesets = match self.rulesets {
            RulesetsSerde::Map(m) => m
                .into_iter()
                .map(|(upstream, path)| RulesetEntry { path, upstream })
                .collect(),
            RulesetsSerde::List(l) => l,
        };

        Ok(Config {
            log_level: self.log_level,
            listen: self.listen,
            manage_resolv_conf: self.manage_resolv_conf,
            strategy: self.strategy,
            default_nameserver: default_ns,
            groups,
            rulesets,
            hosts: self.hosts,
            cache: self.cache,
            firewall: self.firewall,
            dhcp: self.dhcp,
            ra: self.ra,
            web: self.web,
        })
    }
}

impl Config {
    /// 把规范化后的 Config 转回用户可读的 YAML（ConfigYaml 形状），写入磁盘。
    /// 用于配置热更新场景：表单编辑产生新的 Config → 序列化落盘。
    pub fn to_yaml_string(&self) -> Result<String> {
        let yaml = self.to_config_yaml();
        let s = serde_yaml::to_string(&yaml)
            .map_err(|e| anyhow::anyhow!("Failed to serialize config to YAML: {}", e))?;
        Ok(s)
    }

    pub fn save_to(&self, path: &std::path::Path) -> Result<()> {
        let s = self.to_yaml_string()?;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("Failed to create dir {}", parent.display()))?;
            }
        }
        std::fs::write(path, s)
            .with_context(|| format!("Failed to write config to {}", path.display()))?;
        Ok(())
    }

    fn to_config_yaml(&self) -> ConfigYaml {
        let mut groups = self.groups.clone();
        let nameserver = groups
            .shift_remove("default")
            .unwrap_or(UpstreamGroup {
                servers: vec!["rcode://refused".to_string()],
                strategy: Strategy::default(),
                insecure: false,
                client_subnet: None,
            });

        let rules: IndexMap<RuleKey, UpstreamGroupSerde> = groups
            .into_iter()
            .map(|(name, g)| (RuleKey::Single(name), UpstreamGroupSerde::Full(g)))
            .collect();

        let rulesets = RulesetsSerde::List(self.rulesets.clone());

        ConfigYaml {
            log_level: self.log_level,
            listen: self.listen,
            manage_resolv_conf: self.manage_resolv_conf,
            strategy: self.strategy.clone(),
            default_nameserver: self.default_nameserver.iter().map(|a| a.to_string()).collect(),
            nameserver: UpstreamGroupSerde::Full(nameserver),
            rules,
            rulesets,
            hosts: self.hosts.clone(),
            cache: self.cache.clone(),
            firewall: self.firewall.clone(),
            dhcp: self.dhcp.clone(),
            ra: self.ra.clone(),
            web: self.web.clone(),
        }
    }

    /// 生成一份最小可用的空配置：DNS 部分留空占位（nameserver 指向
    /// rcode://refused，即"未配置"状态），web 面板强制开启，监听 0.0.0.0:8087，
    /// 以便用户首次运行时能立刻打开面板去完成配置。
    pub fn generate_empty() -> Self {
        let mut groups = IndexMap::new();
        groups.insert(
            "default".to_string(),
            UpstreamGroup {
                servers: vec!["rcode://refused".to_string()],
                strategy: Strategy::default(),
                insecure: false,
                client_subnet: None,
            },
        );

        Config {
            log_level: LogLevel::Info,
            listen: "127.0.0.1:53".parse().unwrap(),
            manage_resolv_conf: false,
            strategy: IpStrategy::default(),
            default_nameserver: vec![],
            groups,
            rulesets: vec![],
            hosts: IndexMap::new(),
            cache: CacheConfig::default(),
            firewall: None,
            dhcp: DhcpConfig::default(),
            ra: None,
            web: WebConfig {
                enable: true,
                listen: default_web_listen(),
                query_log_size: default_query_log_size(),
                sqlite_path: default_sqlite_path(),
                web_dir: None,
                auth: WebAuthConfig::default(),
            },
        }
    }

    /// 加载配置；若文件不存在，则生成一份空配置并写入该路径，然后返回它。
    /// 用于 "relay run 不指定配置文件也能跑" 的需求。
    pub fn load_or_init(path: &std::path::Path) -> Result<Self> {
        if !path.exists() {
            let config = Self::generate_empty();
            config.save_to(path).with_context(|| {
                format!("Failed to write initial empty config to {}", path.display())
            })?;
            tracing::info!(
                "No config found at {}, generated an empty one. \
                 DNS resolution is disabled until configured via the web panel.",
                path.display()
            );
            return Ok(config);
        }
        Self::load(path)
    }
}

/// 解析 default-nameserver 条目。
///
/// 必须是 IP 字面量（不带协议前缀），默认端口 53。
/// 域名形式被拒绝（否则又陷入循环依赖）。
fn parse_default_nameserver(s: &str) -> Result<SocketAddr> {
    if s.contains("://") {
        bail!(
            "default-nameserver entry must be plain IP, got '{}' (protocol prefix not allowed)",
            s
        );
    }
    // 尝试解析为 SocketAddr 或 IpAddr
    if let Ok(addr) = s.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Ok(ip) = s.parse::<std::net::IpAddr>() {
        return Ok(SocketAddr::new(ip, 53));
    }
    bail!(
        "default-nameserver entry must be IP literal, got '{}' (domain names are not allowed here)",
        s
    )
}

// ============================================================
// Web 面板配置
// ============================================================

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct WebConfig {
    #[serde(default)]
    pub enable: bool,

    /// HTTP 监听地址，如 "127.0.0.1:8080" 或 "0.0.0.0:8080"。
    #[serde(default = "default_web_listen")]
    pub listen: SocketAddr,

    /// 查询日志 ring buffer 容量（内存中保留的最近查询条数）。
    #[serde(default = "default_query_log_size")]
    pub query_log_size: usize,

    /// SQLite 数据库路径（持久化统计与查询日志）。
    #[serde(default = "default_sqlite_path")]
    pub sqlite_path: PathBuf,

    /// 静态资源目录（可选）。若设置则从该目录读取前端文件；
    /// 若未设置则用内嵌资源（include_dir!）。
    pub web_dir: Option<PathBuf>,

    #[serde(default)]
    pub auth: WebAuthConfig,
}

impl Default for WebConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: default_web_listen(),
            query_log_size: default_query_log_size(),
            sqlite_path: default_sqlite_path(),
            web_dir: None,
            auth: WebAuthConfig::default(),
        }
    }
}

fn default_web_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 8087))
}
fn default_query_log_size() -> usize {
    5000
}
fn default_sqlite_path() -> PathBuf {
    PathBuf::from("/var/lib/relay/stats.db")
}

#[derive(Debug, Clone, Deserialize, Serialize, Default, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct WebAuthConfig {
    #[serde(default)]
    pub enable: bool,
    #[serde(default = "default_web_username")]
    pub username: String,
    /// bcrypt 哈希（推荐用 `relay hash-password` 生成）。
    /// 若为空且 enable=true，启动时拒绝启动并提示。
    #[serde(default)]
    pub password_hash: String,
}

fn default_web_username() -> String {
    "admin".to_string()
}

// ============================================================
// DHCP 配置（不变）
// ============================================================

#[derive(Debug, Clone, Deserialize, Serialize, Default, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct DhcpConfig {
    pub v4: Option<DhcpV4Config>,
    pub v6: Option<DhcpV6Config>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct DhcpV4Config {
    #[serde(default)]
    pub enable: bool,
    pub interface: String,
    pub range: [std::net::Ipv4Addr; 2],
    #[serde(default = "default_lease_time")]
    pub lease_time: String,
    #[serde(default = "default_subnet")]
    pub subnet: std::net::Ipv4Addr,
    pub gateway: std::net::Ipv4Addr,
    pub dns: Vec<std::net::Ipv4Addr>,
    pub domain: Option<String>,
    #[serde(default = "default_v4_lease_file")]
    pub lease_file: String,
    #[serde(default = "default_true")]
    pub arp_probe: bool,
    #[serde(default)]
    pub static_leases: Vec<StaticLease>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct StaticLease {
    pub mac: String,
    pub ip: std::net::Ipv4Addr,
    pub hostname: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct DhcpV6Config {
    #[serde(default)]
    pub enable: bool,
    pub interface: String,
    #[serde(default = "default_v6_mode")]
    pub mode: DhcpV6Mode,
    pub prefix: Option<String>,
    pub dns: Vec<std::net::Ipv6Addr>,
    pub domain: Option<String>,
    #[serde(default = "default_v6_lease_file")]
    pub lease_file: String,
    #[serde(default = "default_lease_time")]
    pub lease_time: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum DhcpV6Mode {
    #[default]
    Stateless,
    Stateful,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct RaConfig {
    #[serde(default)]
    pub enable: bool,
    pub interface: String,
    #[serde(default = "default_ra_preference")]
    pub preference: String,
    /// MaxRtrAdvInterval（秒，RFC 4861）；实际发送间隔在 [min_interval, interval] 间随机
    #[serde(default = "default_ra_interval")]
    pub interval: u32,
    /// MinRtrAdvInterval（秒，可选）；默认 0.33 * interval，且受 RFC 4861 约束
    #[serde(default)]
    pub min_interval: Option<u32>,
    #[serde(default)]
    pub managed: bool,
    #[serde(default = "default_true")]
    pub other: bool,
    /// AdvDefaultLifetime（秒）；0 表示不作为默认网关
    #[serde(default = "default_router_lifetime")]
    pub router_lifetime: u16,
    /// AdvCurHopLimit（默认 64，RFC 4861）
    #[serde(default = "default_ra_cur_hop_limit")]
    pub cur_hop_limit: u8,
    /// AdvReachableTime（毫秒，0=unspecified）
    #[serde(default)]
    pub reachable_time: u32,
    /// AdvRetransTimer（毫秒，0=unspecified）
    #[serde(default)]
    pub retrans_timer: u32,
    /// AdvLinkMTU（0 或未设置=不发送 MTU 选项）
    #[serde(default)]
    pub link_mtu: Option<u32>,
    #[serde(default)]
    pub rdnss: Vec<std::net::Ipv6Addr>,
    /// AdvRDNSSLifetime（秒）；缺省为 3 * MaxRtrAdvInterval（RFC 8106 §5.1）
    #[serde(default)]
    pub dns_lifetime: Option<u32>,
    /// FlushRDNSSFlag：停机 final RA 中将 RDNSS lifetime 置 0
    #[serde(default)]
    pub flush_rdnss_on_exit: bool,
    /// AdvDNSSL（DNS 搜索后缀列表，RFC 8106 §5.2）
    #[serde(default)]
    pub dnssl: Vec<String>,
    /// AdvDNSSLLifetime（秒）；缺省为 3 * MaxRtrAdvInterval
    #[serde(default)]
    pub dnssl_lifetime: Option<u32>,
    /// FlushDNSSLFlag：停机 final RA 中将 DNSSL lifetime 置 0
    #[serde(default)]
    pub flush_dnssl_on_exit: bool,
    /// Route Information 选项（type=24，RFC 4191）
    #[serde(default)]
    pub routes: Vec<RaRouteConfig>,
    /// NAT64 Pref64 选项（type=38，RFC 8781）
    #[serde(default)]
    pub nat64_prefixes: Vec<RaNat64PrefixConfig>,
    /// Captive Portal API 选项（type=37，RFC 8910）
    #[serde(default)]
    pub captive_portal: Option<String>,
    /// 客户端白名单（对标 radvd Clients）；配置后周期性 RA 改为逐客户端单播
    #[serde(default)]
    pub clients: Vec<RaClientConfig>,
    /// UnicastOnly：不发送周期性组播 RA（对标 radvd UnicastOnly）
    #[serde(default)]
    pub unicast_only: bool,
    /// UnrestrictedUnicast：允许应答白名单之外的客户端 RS（对标 radvd UnrestrictedUnicast）
    #[serde(default)]
    pub unrestricted_unicast: bool,
    /// AdvRASrcAddress：指定 RA 源 IPv6 地址（须配置在接口上）
    #[serde(default)]
    pub adv_ra_src_address: Option<std::net::Ipv6Addr>,
    /// AdvRAMTU：RA 最大字节预算（不含 IPv6/链路层头，1280~131072）
    #[serde(default)]
    pub ra_mtu: Option<u32>,
    #[serde(default)]
    pub suppress_other_routers: bool,
    /// 前缀选项参数（对学习到的所有前缀生效）
    #[serde(default)]
    pub prefix: RaPrefixConfig,
}

/// Route Information 选项（RFC 4191 §4 / radvd AdvRoute）
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct RaRouteConfig {
    pub prefix: std::net::Ipv6Addr,
    pub prefix_len: u8,
    /// 路由优先级：low / medium / high
    #[serde(default = "default_ra_preference_medium")]
    pub preference: String,
    /// AdvRouteLifetime（秒）
    #[serde(default = "default_route_lifetime")]
    pub lifetime: u32,
    /// RemoveRouteFlag：停机 final RA 中将 lifetime 置 0
    #[serde(default)]
    pub remove_on_exit: bool,
}

/// NAT64 Pref64 选项（RFC 8781 §4 / radvd NAT64Prefix）
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct RaNat64PrefixConfig {
    pub prefix: std::net::Ipv6Addr,
    /// RFC 6052 允许的前缀长度：32 / 40 / 48 / 56 / 64 / 96
    #[serde(default = "default_nat64_prefix_len")]
    pub prefix_len: u8,
    /// 生命周期（秒，按 8 秒向上取整编码到 13 位 Scaled Lifetime）
    #[serde(default = "default_nat64_lifetime")]
    pub lifetime: u32,
}

/// 单个客户端白名单项（对标 radvd Clients）
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct RaClientConfig {
    pub address: std::net::Ipv6Addr,
    /// ignored=true 时该客户端被显式拒绝（对标 radvd `ignored`）
    #[serde(default)]
    pub ignored: bool,
}

fn default_ra_preference_medium() -> String {
    "medium".into()
}
fn default_nat64_prefix_len() -> u8 {
    96
}
fn default_nat64_lifetime() -> u32 {
    65528 // RFC 8781: 13-bit scaled lifetime in 8-second units
}
fn default_route_lifetime() -> u32 {
    1800
}

/// Prefix Information 选项参数（RFC 4861 §4.6.2 / radvd AdvPrefix）
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub struct RaPrefixConfig {
    /// AdvOnLinkFlag：前缀是否 on-link
    #[serde(default = "default_true")]
    pub on_link: bool,
    /// AdvAutonomousFlag：是否允许 SLAAC
    #[serde(default = "default_true")]
    pub autonomous: bool,
    /// AdvValidLifetime（秒，0xffffffff = infinity）
    #[serde(default = "default_adv_valid_lifetime")]
    pub valid_lifetime: u32,
    /// AdvPreferredLifetime（秒，0xffffffff = infinity，须 <= valid_lifetime）
    #[serde(default = "default_adv_preferred_lifetime")]
    pub preferred_lifetime: u32,
    /// DeprecatePrefixFlag：停机 final RA 中将 preferred lifetime 置 0
    #[serde(default)]
    pub deprecate_on_exit: bool,
    /// DecrementLifetimesFlag：随发送时间递减生命周期，归零后停止通告
    #[serde(default)]
    pub decrement_lifetimes: bool,
}

impl Default for RaPrefixConfig {
    fn default() -> Self {
        Self {
            on_link: true,
            autonomous: true,
            valid_lifetime: default_adv_valid_lifetime(),
            preferred_lifetime: default_adv_preferred_lifetime(),
            deprecate_on_exit: false,
            decrement_lifetimes: false,
        }
    }
}

fn default_lease_time() -> String {
    "24h".into()
}
fn default_subnet() -> std::net::Ipv4Addr {
    "255.255.255.0".parse().unwrap()
}
fn default_v4_lease_file() -> String {
    "/var/lib/relay/dhcp4.leases".into()
}
fn default_v6_lease_file() -> String {
    "/var/lib/relay/dhcp6.leases".into()
}
fn default_v6_mode() -> DhcpV6Mode {
    DhcpV6Mode::Stateless
}
fn default_ra_preference() -> String {
    "high".into()
}
fn default_ra_interval() -> u32 {
    30
}
fn default_router_lifetime() -> u16 {
    1800
}
fn default_ra_cur_hop_limit() -> u8 {
    64
}
fn default_adv_valid_lifetime() -> u32 {
    86400
}
fn default_adv_preferred_lifetime() -> u32 {
    14400
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load_yaml(text: &str) -> Result<Config> {
        let path = std::env::temp_dir().join(format!(
            "relay-config-test-{}-{}.yaml",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::write(&path, text)?;
        let result = Config::load(&path);
        let _ = std::fs::remove_file(&path);
        result
    }

    const BASE: &str = "listen: 127.0.0.1:53\nnameserver: ['udp://223.5.5.5:53']\n";

    #[test]
    fn top_level_ra_is_parsed_and_serialized_at_top_level() {
        let cfg = load_yaml(&format!(
            "{BASE}dhcp:\n  v4:\n    enable: true\n    interface: eth0\n    range: ['192.168.1.100', '192.168.1.200']\n    gateway: 192.168.1.1\n    dns: [192.168.1.1]\nra:\n  enable: true\n  interface: eth0\n  rdnss: ['fd00::2']\n"
        ))
        .unwrap();
        let ra = cfg.ra.as_ref().unwrap();
        assert!(ra.enable);
        assert_eq!(ra.interface, "eth0");
        assert_eq!(ra.rdnss, vec!["fd00::2".parse::<std::net::Ipv6Addr>().unwrap()]);

        let yaml = cfg.to_yaml_string().unwrap();
        let root: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
        assert!(root.get("ra").is_some(), "ra must be top-level");
        assert!(root.get("dhcp").and_then(|d| d.get("ra")).is_none(), "dhcp.ra must not exist");
        let roundtrip = load_yaml(&yaml).unwrap();
        assert_eq!(roundtrip.ra, cfg.ra);
    }

    #[test]
    fn legacy_dhcp_ra_is_migrated_to_top_level() {
        let cfg = load_yaml(&format!(
            "{BASE}dhcp:\n  v6:\n    enable: true\n    interface: eth0\n    dns: ['fd00::2']\n  ra:\n    enable: true\n    interface: eth0\n    rdnss: ['fd00::9']\n"
        ))
        .unwrap();
        let ra = cfg.ra.as_ref().unwrap();
        assert!(ra.enable);
        assert_eq!(ra.rdnss, vec!["fd00::9".parse::<std::net::Ipv6Addr>().unwrap()]);
        assert!(!cfg.to_yaml_string().unwrap().contains("dhcp:\n  ra:"));
    }

    #[test]
    fn top_level_ra_takes_precedence_over_legacy_dhcp_ra() {
        let cfg = load_yaml(&format!(
            "{BASE}dhcp:\n  ra:\n    enable: true\n    interface: eth9\nra:\n  enable: true\n  interface: eth0\n"
        ))
        .unwrap();
        assert_eq!(cfg.ra.as_ref().unwrap().interface, "eth0");
    }

    #[test]
    fn example_config_loads_with_top_level_ra() {
        let cfg = load_yaml(include_str!("../config.example.yaml")).unwrap();
        assert!(cfg.ra.as_ref().unwrap().enable);
        assert_eq!(cfg.ra.as_ref().unwrap().interface, "eth0");
    }
}
