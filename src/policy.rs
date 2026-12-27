//! Build the only route policy used by the desktop client. No subscription
//! can provide an inbound, arbitrary outbound, file path, script or API.
use crate::{
    checks::{Gateway, SITES},
    profile::Res,
};
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
    Engine,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::IpAddr;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Mode {
    #[default]
    All,
    Only,
    Except,
    Manual,
    System,
}
impl Mode {
    pub fn tun(self) -> bool {
        matches!(self, Self::All | Self::Only | Self::Except)
    }
    pub fn split(self) -> bool {
        matches!(self, Self::Only | Self::Except)
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::All => "Весь ПК",
            Self::Only => "Только выбранные",
            Self::Except => "Кроме выбранных",
            Self::Manual => "Прокси 127.0.0.1:20808",
            Self::System => "Системный прокси",
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub apps: Vec<String>,
    pub mode: Mode,
    pub ping: crate::checks::ping::Options,
    pub monitor: bool,
    pub interval: u32,
    pub widget: bool,
    pub auto: bool,
    pub traffic: bool,
    pub lan: bool,
    pub ru: bool,
    pub personal: bool,
    pub direct_hosts: Vec<String>,
    pub routes: bool,
    pub dns_cache: bool,
    pub jumbo: bool,
    pub tfo: bool,
    pub mux: bool,
    pub dark: bool,
    pub hotkey: bool,
    pub startup: bool,
    pub connect: bool,
    pub update: bool,
    pub compatibility: bool,
    pub device: bool,
    pub installation: String,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            apps: vec![],
            mode: Mode::All,
            ping: Default::default(),
            monitor: true,
            interval: 90,
            widget: true,
            auto: false,
            traffic: false,
            lan: true,
            ru: false,
            personal: false,
            direct_hosts: vec!["vverh-app.er.ru".into(), "ideputat.er.ru".into()],
            routes: false,
            dns_cache: false,
            jumbo: false,
            tfo: false,
            mux: false,
            dark: false,
            hotkey: false,
            startup: false,
            connect: false,
            update: false,
            compatibility: false,
            device: false,
            installation: String::new(),
        }
    }
}
impl Settings {
    pub fn validate(&self) -> Res<()> {
        self.ping.validate()?;
        if self.direct_hosts.len() > 128
            || self
                .direct_hosts
                .iter()
                .any(|d| direct_host(d).as_ref() != Ok(d))
        {
            return Err("Проверьте адреса в разделе «Мои сайты».");
        }
        if self.personal && self.direct_hosts.is_empty() {
            return Err("Добавьте сайт или выключите «Мои сайты напрямую».");
        }
        if self.apps.len() > 128 || self.apps.iter().any(|a| !valid_path(a)) {
            return Err("Проверьте список программ. Выберите до 128 локальных файлов .exe.");
        }
        if self.mode.split() && self.apps.is_empty() {
            return Err("Выберите хотя бы одно приложение.");
        }
        if !(30..=1800).contains(&self.interval) {
            return Err("Интервал проверки: от 30 до 1800 секунд.");
        }
        Ok(())
    }
}
const HOST_ERR:&str="Укажите домен или ссылку HTTP/HTTPS без логина и пароля. Разделяйте сайты пробелами или переносами строк.";
fn direct_host(raw: &str) -> Res<String> {
    let s = raw.trim_matches(['<', '>']);
    let s = if let Some((label, link)) = s
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(')'))
        .and_then(|v| v.split_once("]("))
    {
        if label != link {
            return Err(HOST_ERR);
        }
        link
    } else {
        s
    };
    if s.contains(['@', '\\', '*']) || s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(HOST_ERR);
    }
    let u = if s.contains("://") {
        url::Url::parse(s)
    } else {
        url::Url::parse(&format!("https://{s}"))
    }
    .map_err(|_| HOST_ERR)?;
    if !matches!(u.scheme(), "https" | "http") || !u.username().is_empty() || u.password().is_some()
    {
        return Err(HOST_ERR);
    }
    let host = u.domain().ok_or(HOST_ERR)?.trim_end_matches('.');
    if !host.contains('.')
        || host.len() > 253
        || host.split('.').any(|p| {
            p.is_empty()
                || p.len() > 63
                || p.starts_with('-')
                || p.ends_with('-')
                || !p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(HOST_ERR);
    }
    Ok(host.into())
}
pub fn parse_hosts(text: &str) -> Res<Vec<String>> {
    let mut hosts = Vec::new();
    for token in text.split_whitespace() {
        let host = direct_host(token)?;
        if !hosts.contains(&host) {
            hosts.push(host);
        }
        if hosts.len() > 128 {
            return Err("В личном списке можно сохранить до 128 сайтов.");
        }
    }
    Ok(hosts)
}
/// Parse a single UIA value. Unlike free-form preferences, the browser
/// must supply an unambiguous authority, never markup or a list of hosts.
pub fn browser_host(raw: &str) -> Option<String> {
    if raw.len() > 131072 || raw.contains(['\\', '<', '>']) || raw.chars().any(|c| c.is_control()) {
        return None;
    }
    let rest = raw
        .split_once("://")
        .filter(|(scheme, _)| {
            scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http")
        })
        .map_or(raw, |(_, v)| v);
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty()
        || authority.contains(['@', '%', '[', ']'])
        || authority.chars().any(char::is_whitespace)
    {
        return None;
    }
    let name = match authority.split_once(':') {
        Some((host, port)) => {
            if port.is_empty()
                || !port.bytes().all(|c| c.is_ascii_digit())
                || port.parse::<u16>().ok()? == 0
            {
                return None;
            }
            host
        }
        None => authority,
    };
    if name.ends_with("..") || name.contains('*') {
        return None;
    }
    let host = parse_hosts(name).ok()?.pop()?;
    if host.ends_with(".localhost") || host.ends_with(".local") {
        return None;
    }
    Some(host)
}

impl Settings {
    pub fn edit_host(&self, domain: &str, remove: bool, enable: bool) -> Res<Self> {
        if browser_host(domain).as_deref() != Some(domain) {
            return Err(HOST_ERR);
        }
        let mut next = self.clone();
        if remove {
            next.direct_hosts.retain(|d| d != domain);
            next.personal &= !next.direct_hosts.is_empty();
        } else {
            if !next.direct_hosts.iter().any(|d| d == domain) {
                next.direct_hosts.push(domain.to_owned());
            }
            next.personal |= enable;
        }
        next.validate()?;
        Ok(next)
    }
}
pub fn valid_path(path: &str) -> bool {
    path.len() <= 4096
        && path.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && path.as_bytes().get(1..3) == Some(b":\\")
        && path.to_ascii_lowercase().ends_with(".exe")
        && !path
            .chars()
            .any(|c| c.is_control() || matches!(c, '*' | '?' | '"' | '|' | '<' | '>'))
}
/// Windows paths are case insensitive. sing-box's literal process_path uses
/// a case-sensitive map. Match a fully anchored, escaped RE2 expression.
pub fn path_re(path: &str) -> String {
    let mut s = String::from("(?i)^");
    for c in path.chars() {
        if r"\.+*?()|[]{}^$".contains(c) {
            s.push('\\')
        }
        s.push(c);
    }
    s.push('$');
    s
}
pub fn decode64(s: &str) -> Option<String> {
    [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
        .iter()
        .find_map(|e| String::from_utf8(e.decode(s.trim()).ok()?).ok())
}
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Metadata {
    pub title: String,
    pub support: String,
    pub announce: String,
    pub hours: u32,
    pub fetched: u64,
    pub routing: String,
}
pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn clean_header(s: &str, limit: usize) -> String {
    let plain = s
        .strip_prefix("base64:")
        .and_then(decode64)
        .unwrap_or_else(|| s.to_owned());
    plain
        .chars()
        .filter(|c| {
            !c.is_control() && !matches!(*c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
        })
        .take(limit)
        .collect()
}
impl Metadata {
    pub fn read(mut header: impl FnMut(&str) -> String) -> Self {
        let addr = header("support-url");
        let support = url::Url::parse(&addr)
            .ok()
            .filter(|v| {
                v.scheme() == "https"
                    && v.username().is_empty()
                    && v.password().is_none()
                    && addr.len() <= 512
            })
            .map(|v| v.to_string())
            .unwrap_or_default();
        let hours = header("profile-update-interval")
            .trim()
            .parse::<u32>()
            .unwrap_or(0)
            .min(720);
        let routing = header("routing");
        Self {
            title: clean_header(&header("profile-title"), 80),
            announce: clean_header(&header("announce"), 1024),
            hours,
            fetched: now(),
            support,
            routing: if routing.len() <= 32768 {
                routing
            } else {
                String::new()
            },
        }
    }
    pub fn delay(&self, at: u64) -> Option<u64> {
        (self.hours != 0).then(|| {
            self.fetched
                .saturating_add(u64::from(self.hours.clamp(1, 720)) * 3600)
                .saturating_sub(at)
        })
    }
}
#[derive(Default)]
pub struct Routes {
    pub rules: Vec<Value>,
    pub geo_ip: bool,
    pub geo_site: bool,
    pub skipped: usize,
}
fn cidr(x: &str) -> bool {
    let (a, p) = x.split_once('/').map_or((x, None), |(a, b)| (a, Some(b)));
    let Ok(ip) = a.parse::<IpAddr>() else {
        return false;
    };
    p.is_none_or(|v| {
        v.parse::<u8>()
            .is_ok_and(|n| n <= if ip.is_ipv4() { 32 } else { 128 })
    })
}
fn domain(x: &str) -> bool {
    x.len() <= 253
        && x.split('.').all(|w| {
            !w.is_empty()
                && w.len() <= 63
                && w.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}
pub fn routing(raw: &str) -> Routes {
    let mut parsed = Routes::default();
    let raw = raw.trim();
    if raw.is_empty() || raw == "happ://routing/off" {
        return parsed;
    }
    let b = raw
        .strip_prefix("happ://routing/add/")
        .or_else(|| raw.strip_prefix("happ://routing/onadd/"))
        .or_else(|| raw.strip_prefix("base64:"))
        .unwrap_or(raw);
    let Some(doc) = decode64(b)
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .filter(|v| v.is_object())
    else {
        parsed.skipped = 1;
        return parsed;
    };
    let mut entries = 0;
    for (prefix, target) in [
        ("Block", "reject"),
        ("Proxy", "proxy"),
        ("Direct", "direct"),
    ] {
        for field in ["Sites", "Ip"] {
            let Some(items) = doc[format!("{prefix}{field}")].as_array() else {
                continue;
            };
            for v in items {
                entries += 1;
                if entries > 256 {
                    parsed.skipped += 1;
                    continue;
                }
                let x = v.as_str().unwrap_or("").trim();
                let mut rule = if x == "geoip:ru" {
                    parsed.geo_ip = true;
                    json!({"rule_set":"geoip-ru"})
                } else if matches!(x, "geosite:category-ru" | "geosite:ru") {
                    parsed.geo_site = true;
                    json!({"rule_set":"geosite-category-ru"})
                } else if field == "Ip" && cidr(x) {
                    json!({"ip_cidr":x})
                } else if field == "Sites" && x.strip_prefix("full:").is_some_and(domain) {
                    json!({"domain":&x[5..]})
                } else if field == "Sites" && domain(x.strip_prefix("domain:").unwrap_or(x)) {
                    json!({"domain_suffix":x.strip_prefix("domain:").unwrap_or(x)})
                } else {
                    parsed.skipped += 1;
                    continue;
                };
                if target == "reject" {
                    rule["action"] = json!("reject")
                } else {
                    rule["action"] = json!("route");
                    rule["outbound"] = json!(target);
                }
                parsed.rules.push(rule);
            }
        }
    }
    parsed
}
pub fn tuned(mut out: Value, p: &Settings) -> Value {
    let kind = out["type"].as_str().unwrap_or_default().to_owned();
    if p.tfo
        && matches!(
            kind.as_str(),
            "vless" | "vmess" | "trojan" | "shadowsocks" | "socks"
        )
    {
        out["tcp_fast_open"] = json!(true);
    }
    if p.mux
        && matches!(kind.as_str(), "vless" | "vmess" | "trojan" | "shadowsocks")
        && out["flow"].is_null()
    {
        out["multiplex"] = json!({"enabled":true,"protocol":"h2mux","max_connections":2});
    }
    out
}
pub fn build(
    primary: &Value,
    others: &[Value],
    opts: &Settings,
    meta: &Metadata,
    gate: &Gateway,
) -> Res<Value> {
    opts.validate()?;
    let auto = opts.auto && !others.is_empty();
    let mut out = tuned(primary.clone(), opts);
    out["tag"] = json!(if auto { "node-0" } else { "proxy" });
    let mut outbounds = vec![out, json!({"type":"direct","tag":"direct"})];
    let mut paths = Vec::new();
    for (i, p) in others.iter().take(5).enumerate() {
        let mut o = tuned(p.clone(), opts);
        let tag = format!("node-{}", i + 1);
        o["tag"] = json!(tag);
        outbounds.push(o);
        paths.push(tag);
    }
    if auto {
        let tags = std::iter::once("node-0".to_string())
            .chain(paths.clone())
            .collect::<Vec<_>>();
        let target = format!("https://{}{}", SITES[0].host, SITES[0].path);
        outbounds.push(json!({"type":"urltest","tag":"proxy","outbounds":tags,"url":target,
            "interval":"3m","tolerance":90,"idle_timeout":"15m","interrupt_exist_connections":false}));
    }
    let mut cfg = json!({"log":{"disabled":true},"outbounds":outbounds,"route":{"final":"proxy","default_domain_resolver":"local"}});
    let mut rules = vec![];
    if opts.mode.tun() {
        cfg["inbounds"] = json!([{"type":"tun","tag":"desktop","interface_name":"Leto","address":["172.29.244.1/30","fd68:bf19:ce40::1/126"],
            "mtu":if opts.jumbo{9000}else{1500},"auto_route":true,"strict_route":true,"stack":"system","dns_mode":"hijack"}]);
        cfg["dns"] = json!({"servers":[{"type":"https","tag":"remote","server":"1.1.1.1","detour":"proxy"},{"type":"local","tag":"local"}],"final":"remote","reverse_mapping":true});
        cfg["route"]["auto_detect_interface"] = json!(true);
        if opts.ru || opts.routes || opts.personal {
            rules.push(
                json!({"action":"sniff","sniffer":["dns","tls","http","quic"],"timeout":"300ms"}),
            );
        } else {
            rules.push(json!({"port":53,"action":"sniff","sniffer":["dns"],"timeout":"100ms"}));
        }
        rules.push(json!({"protocol":"dns","action":"hijack-dns"}));
        // A fragmented/unknown DNS packet must not fall through to direct.
        rules.push(json!({"port":53,"action":"hijack-dns"}));
        if opts.mode.split() {
            let apps = opts.apps.iter().map(|a| path_re(a)).collect::<Vec<_>>();
            rules.push(json!({"process_path_regex":apps,"invert":opts.mode==Mode::Only,"action":"route","outbound":"direct"}));
        }
    } else {
        cfg["inbounds"] = json!([{"type":"mixed","tag":"desktop","listen":"127.0.0.1","listen_port":20808,"set_system_proxy":opts.mode==Mode::System}]);
        cfg["dns"] = json!({"servers":[{"type":"local","tag":"local"}]});
    }
    if opts.lan {
        rules.push(json!({"ip_is_private":true,"action":"route","outbound":"direct"}))
    }
    let mut dns_rules = Vec::new();
    if opts.personal {
        // Keep saved hosts intact; never turn www.tld into a TLD-wide bypass.
        let suffixes: Vec<_> = opts
            .direct_hosts
            .iter()
            .map(|host| {
                host.strip_prefix("www.")
                    .filter(|rest| rest.contains('.'))
                    .unwrap_or(host)
            })
            .collect();
        if opts.mode.tun() {
            dns_rules.push(
                json!({"domain_suffix":suffixes,"query_type":["AAAA","HTTPS"],
                "action":"predefined","rcode":"NOERROR"}),
            );
            dns_rules.push(json!({"domain_suffix":suffixes,"action":"route","server":"local"}));
        }
        rules.push(json!({"domain_suffix":suffixes,"action":"route","outbound":"direct"}));
    }
    let mut imported = if opts.routes {
        routing(&meta.routing)
    } else {
        Routes::default()
    };
    rules.append(&mut imported.rules);
    let mut sets = vec![];
    for (tag, used) in [
        ("geoip-ru", imported.geo_ip),
        ("geosite-category-ru", imported.geo_site),
    ] {
        if opts.ru || used {
            sets.push(json!({"type":"local","tag":tag,"format":"binary","path":format!("rules/{tag}.srs")}))
        }
    }
    if !sets.is_empty() {
        cfg["route"]["rule_set"] = json!(sets)
    }
    if opts.ru {
        if opts.mode.tun() {
            // Russian sites go out directly, so they must also be resolved by the
            // ISP resolver of the physical adapter (`local` skips the TUN). Through
            // the remote DoH over the proxy they would get addresses picked for the
            // foreign exit node (geo-DNS/CDN, geo-fenced or blocked edges), which
            // then fail when dialled directly from Russia.
            dns_rules
                .push(json!({"rule_set":"geosite-category-ru","action":"route","server":"local"}));
            dns_rules.push(
                json!({"domain_suffix":["ru","xn--p1ai","su"],"action":"route","server":"local"}),
            );
        }
        rules.push(json!({"rule_set":["geoip-ru","geosite-category-ru"],"action":"route","outbound":"direct"}));
        rules.push(
            json!({"domain_suffix":["ru","xn--p1ai","su"],"action":"route","outbound":"direct"}),
        );
    }
    if !dns_rules.is_empty() {
        cfg["dns"]["rules"] = Value::Array(dns_rules);
    }
    cfg["route"]["rules"] = json!(rules);
    if opts.dns_cache {
        let folder = std::env::var_os("LOCALAPPDATA")
            .map(std::path::PathBuf::from)
            .ok_or("Недоступен каталог локального кэша.")?
            .join("LetoDesktop");
        std::fs::create_dir_all(&folder).map_err(|_| "Не удалось создать каталог кэша.")?;
        cfg["experimental"]["cache_file"] =
            json!({"enabled":true,"path":folder.join("cache.db"),"store_dns":true});
    }
    // path-0 follows urltest, so expose the first individual node separately
    // for the per-server ChatGPT test. Other slots retain their indices.
    if auto {
        paths.push("node-0".into());
    }
    gate.attach_paths(&mut cfg, &paths);
    Ok(cfg)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inbounds_and_direct_policy() {
        let gate = Gateway::new().unwrap();
        let mut s = Settings {
            mode: Mode::Only,
            ..Default::default()
        };
        assert!(build(&json!({}), &[], &s, &Metadata::default(), &gate).is_err());
        s.apps.push(r"C:\Apps\Foo (new)\Bar+.exe".into());
        let c = build(
            &json!({"type":"socks"}),
            &[],
            &s,
            &Metadata::default(),
            &gate,
        )
        .unwrap();
        let r = &c["route"]["rules"];
        assert_eq!(r[0]["outbound"], "proxy");
        assert_eq!(r[0]["inbound"], "leto-check");
        assert_eq!(r[2]["action"], "sniff");
        assert_eq!(r[2]["port"], 53);
        assert_eq!(r[3]["protocol"], "dns");
        assert_eq!(
            r[5]["process_path_regex"][0],
            r"(?i)^C:\\Apps\\Foo \(new\)\\Bar\+\.exe$"
        );
        assert_eq!(r[5]["invert"], true);
        assert_eq!(c["route"]["final"], "proxy");
        assert_eq!(c["inbounds"][0]["mtu"], 1500);
        assert!(c.get("experimental").is_none());
    }
    #[test]
    fn personal_routes_are_opt_in_and_scoped() {
        let gate = Gateway::new().unwrap();
        let mut s: Settings = serde_json::from_str("{}").unwrap();
        let urls="[https://vverh-app.er.ru/](https://vverh-app.er.ru/)\u{a0}https://ideputat.er.ru/\nHTTPS://IDEPUTAT.ER.RU/path?key=abc";
        assert_eq!(parse_hosts(urls).unwrap(), s.direct_hosts);
        assert_eq!(parse_hosts("пример.рф").unwrap(), ["xn--e1afmkfd.xn--p1ai"]);
        for bad in [
            "ru",
            "*.ru",
            "127.0.0.1",
            "https://user:pass@example.org",
            "file:///tmp/item",
            "[a](https://b.ru)",
        ] {
            assert!(parse_hosts(bad).is_err());
        }
        let make = |s: &Settings| {
            build(
                &json!({"type":"socks"}),
                &[],
                s,
                &Metadata::default(),
                &gate,
            )
            .unwrap()
        };
        let off = make(&s);
        assert!(!off.to_string().contains("er.ru"));
        assert!(off["dns"].get("rules").is_none());
        assert_eq!(off["dns"]["reverse_mapping"], true);
        assert_eq!(off["route"]["rules"][2]["timeout"], "100ms");
        s.personal = true;
        s.direct_hosts =
            parse_hosts("HTTPS://WWW.Example.com/path app.example.org www.test").unwrap();
        let suffixes = json!(["example.com", "app.example.org", "www.test"]);
        let c = make(&s);
        let last = c["route"]["rules"].as_array().unwrap().last().unwrap();
        assert_eq!(
            last,
            &json!({"domain_suffix":suffixes,"action":"route","outbound":"direct"})
        );
        assert_eq!(c["route"]["rules"][2]["timeout"], "300ms");
        assert!(c["route"]["rule_set"].is_null());
        let dns = &c["dns"]["rules"];
        assert_eq!(
            dns,
            &json!([
                {"domain_suffix":suffixes,"query_type":["AAAA","HTTPS"],"action":"predefined","rcode":"NOERROR"},
                {"domain_suffix":suffixes,"action":"route","server":"local"}
            ])
        );
        s.ru = true;
        let ru = make(&s);
        let rules = ru["dns"]["rules"].as_array().unwrap();
        assert_eq!(&rules[..2], dns.as_array().unwrap());
        assert_eq!(rules[2]["rule_set"], "geosite-category-ru");
        assert_eq!(rules.len(), 4);
        for mode in [Mode::Manual, Mode::System] {
            s.mode = mode;
            s.ru = false;
            let proxy = make(&s);
            assert!(proxy["dns"].get("rules").is_none());
            assert!(proxy["dns"].get("reverse_mapping").is_none());
            assert_eq!(
                proxy["route"]["rules"].as_array().unwrap().last(),
                Some(last)
            );
        }
    }
    #[test]
    fn personal_routes_precede_subscription_rules() {
        let s = Settings {
            personal: true,
            direct_hosts: vec!["www.app.example.org".into()],
            routes: true,
            ..Default::default()
        };
        let meta = Metadata {
            routing: STANDARD.encode(
                r#"{"BlockSites":["full:app.example.org"],"ProxySites":["domain:example.org"]}"#,
            ),
            ..Default::default()
        };
        let c = build(
            &json!({"type":"socks"}),
            &[],
            &s,
            &meta,
            &Gateway::new().unwrap(),
        )
        .unwrap();
        let rules = c["route"]["rules"].as_array().unwrap();
        let i = rules
            .iter()
            .position(|r| r["domain_suffix"] == json!(["app.example.org"]))
            .unwrap();
        assert_eq!(rules[i - 1]["ip_is_private"], true);
        assert_eq!(rules[i]["outbound"], "direct");
        assert_eq!(rules[i + 1]["action"], "reject");
        assert_eq!(rules[i + 2]["outbound"], "proxy");
    }
    #[test]
    fn russian_sites_resolve_locally() {
        let gate = Gateway::new().unwrap();
        let s = Settings {
            ru: true,
            ..Default::default()
        };
        let c = build(
            &json!({"type":"socks"}),
            &[],
            &s,
            &Metadata::default(),
            &gate,
        )
        .unwrap();
        let d = &c["dns"]["rules"];
        assert_eq!(d[0]["rule_set"], "geosite-category-ru");
        assert_eq!(d[0]["server"], "local");
        assert_eq!(d[1]["server"], "local");
        assert_eq!(c["dns"]["final"], "remote");
        let off = build(
            &json!({"type":"socks"}),
            &[],
            &Settings::default(),
            &Metadata::default(),
            &gate,
        )
        .unwrap();
        assert!(off["dns"].get("rules").is_none());
    }
    #[test]
    fn constrained_routing() {
        let doc = json!({"DirectSites":["domain:example.org","geosite:category-ru","regexp:.*"],"ProxyIp":["geoip:ru","10.0.0.2/32","bad"],"BlockSites":["full:ads.example.net"],"Geoipurl":"https://ignored.invalid"});
        let p = routing(&format!(
            "happ://routing/onadd/{}",
            STANDARD.encode(doc.to_string())
        ));
        assert_eq!(p.skipped, 2);
        assert_eq!(p.rules.len(), 5);
        assert!(p.geo_ip && p.geo_site);
        assert_eq!(p.rules[0]["action"], "reject");
        assert!(!json!(p.rules).to_string().contains("ignored"));
    }
    #[test]
    fn metadata_limits() {
        let m = Metadata::read(|k| match k {
            "profile-title" => format!("base64:{}", STANDARD.encode("Тест")),
            "profile-update-interval" => "6".into(),
            "support-url" => "file:///C:/bad".into(),
            _ => String::new(),
        });
        assert_eq!(m.title, "Тест");
        assert_eq!(m.support, "");
        assert_eq!(m.delay(m.fetched + 60), Some(21540));
    }
}
