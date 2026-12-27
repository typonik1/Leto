use super::profile::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::json;
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    process::{Command, Stdio},
    thread,
    time::Duration,
};

const KEY:&str="vless://11111111-2222-4333-8444-555555555555@example.org:443?security=tls&type=ws&host=example.org&path=%2Fa%3Fx%3D1#Test%20EU";
fn examples() -> Vec<String> {
    let vm=STANDARD.encode(json!({"v":"2","ps":"VMess","add":"example.org","port":"443","id":"11111111-2222-4333-8444-555555555555","net":"ws","tls":"tls","path":"/","aid":"0"}).to_string());
    vec![KEY.into(), format!("vmess://{vm}"),
 format!("{}?security=reality&flow=xtls-rprx-vision&pbk={}&sni=example.org&sid=0123456789abcdef&fp=chrome",KEY.split('?').next().unwrap(),base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([71u8;32])),
 "trojan://p%40ss@ex.net:443?type=grpc&serviceName=abc".into(),
 "hy2://sample@example.net:443?sni=example.net&obfs=salamander&obfs-password=test".into(),
 format!("ss://{}@example.net:8443",STANDARD.encode("aes-256-gcm:demo")),
 format!("ss://{}",STANDARD.encode("aes-128-gcm:demo@example.net:8443")),
 "socks5://user:pass@[::1]:9080".into()]
}
#[test]
fn subscription() {
    let sub = STANDARD.encode(format!("{}\ninvalid://untrusted", examples().join("\n")));
    let l = parse(&sub).unwrap();
    assert_eq!(l.items.len(), 8);
    assert_eq!(l.skipped, 1);
    assert_eq!(l.items[0].out["transport"]["path"], "/a?x=1");
    assert_eq!(l.items[3].out["password"], "p@ss");
    assert_eq!(l.items[7].out["server"], "::1");
    assert_eq!(l.items[0].label, "Test EU   ·   VLESS WS");
}
#[test]
fn reject_unsafe() {
    for x in [
        "happ://crypt5/abcd",
        "http://ex.com",
        "vless://bad",
        "{\"outbounds\":[]}",
        "ss://broken",
        "hy2://demo@test.net:443?insecure=1",
        "trojan://demo@test.net:443?type=xhttp",
        "trojan://demo@test.net:443?security=none",
        "ss://aes-256-gcm:pass@test.net:8443?plugin=unknown",
    ] {
        assert!(parse(x).is_err())
    }
}
#[test]
fn wrapped_url() {
    assert_eq!(
        source("happ://add/https%3A%2F%2Fexample.org%2Fx").unwrap(),
        "https://example.org/x"
    )
}
#[test]
fn local_only() {
    let l = parse(KEY).unwrap();
    let c = fixture_config(
        &l.items[0].out,
        false,
        &crate::checks::Gateway::new().unwrap(),
    );
    assert_eq!(c["inbounds"][0]["listen"], "127.0.0.1");
    assert_eq!(c["route"]["final"], "proxy");
    assert_eq!(c["outbounds"].as_array().unwrap().len(), 2)
}
pub(crate) fn core(mode: &str, c: serde_json::Value) -> std::process::Child {
    let mut p = Command::new(std::env::var("LETO_CORE").expect("Set LETO_CORE to sing-box"))
        .args([mode, "-c", "stdin"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    p.stdin
        .take()
        .unwrap()
        .write_all(c.to_string().as_bytes())
        .unwrap();
    p
}
#[test]
#[ignore = "requires LETO_CORE"]
fn validate_configs() {
    for x in examples() {
        let l = parse(&x).unwrap();
        for tun in [false, true] {
            assert!(
                core("check", {
                    fixture_config(
                        &l.items[0].out,
                        tun,
                        &crate::checks::Gateway::new().unwrap(),
                    )
                })
                .wait()
                .unwrap()
                .success(),
                "{x}"
            )
        }
    }
}
#[test]
#[ignore = "requires LETO_CORE and free loopback ports"]
fn local_roundtrip() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let dest = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut b = [0; 4];
        sock.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"ping");
        sock.write_all(b"pong").unwrap();
    });
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut peer = core(
        "run",
        json!({"log":{"disabled":true},"inbounds":[{"type":"shadowsocks","network":"tcp","listen":"127.0.0.1","listen_port":port,"method":"aes-256-gcm","password":"sample"}],"outbounds":[{"type":"direct"}]}),
    );
    let l = parse(&format!("ss://aes-256-gcm:sample@127.0.0.1:{port}")).unwrap();
    // Never let the LAN exception short-circuit the peer under test.
    let mut cfg = fixture_config(
        &l.items[0].out,
        false,
        &crate::checks::Gateway::new().unwrap(),
    );
    cfg["route"]["rules"]
        .as_array_mut()
        .unwrap()
        .retain(|rule| rule["ip_is_private"] != true);
    let mut client = core("run", cfg);
    let result = (|| -> std::io::Result<Vec<u8>> {
        let wait = |port: u16| -> std::io::Result<TcpStream> {
            let start = std::time::Instant::now();
            loop {
                match TcpStream::connect_timeout(
                    &([127, 0, 0, 1], port).into(),
                    Duration::from_millis(250),
                ) {
                    Ok(s) => return Ok(s),
                    Err(e) if start.elapsed() > Duration::from_secs(8) => return Err(e),
                    Err(_) => thread::park_timeout(Duration::from_millis(50)),
                }
            }
        };
        drop(wait(port)?);
        let mut s = wait(20808)?;
        s.set_read_timeout(Some(Duration::from_secs(4)))?;
        write!(s, "CONNECT {dest} HTTP/1.1\r\nHost: {dest}\r\n\r\n")?;
        let mut r = Vec::new();
        let mut ch = [0; 1];
        while !r.ends_with(b"\r\n\r\n") && r.len() < 2048 {
            s.read_exact(&mut ch)?;
            r.push(ch[0]);
        }
        s.write_all(b"ping")?;
        let mut b = [0; 4];
        s.read_exact(&mut b)?;
        Ok(b.to_vec())
    })();
    for p in [&mut client, &mut peer] {
        let _ = p.kill();
        let _ = p.wait();
    }
    assert_eq!(result.unwrap(), b"pong");
    server.join().unwrap();
}

fn xray_fixture() -> serde_json::Value {
    json!({"remarks":"Demo","inbounds":[{"listen":"0.0.0.0","port":1080}],"routing":{"balancers":[{}]},
       "outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"example.org","port":"443","users":[{"id":"11111111-2222-4333-8444-555555555555","flow":"xtls-rprx-vision","encryption":"none"}]}]},
       "streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":"example.org","publicKey":base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([71u8;32]),"shortId":"0123456789abcdef"}}},
       {"protocol":"freedom"},{"protocol":"blackhole"}]})
}
#[test]
fn xray_extract_only_independent_servers() {
    let mut doc = xray_fixture();
    let mut ws = doc["outbounds"][0].clone();
    ws["settings"]["vnext"][0]["users"][0]["flow"] = json!("");
    ws["streamSettings"] = json!({"network":"ws","security":"tls","tlsSettings":{"serverName":"example.org","alpn":["http/1.1"]},"wsSettings":{"path":"/demo","headers":{"Host":"example.org"}}});
    let mut xhttp = ws.clone();
    xhttp["streamSettings"]["network"] = json!("xhttp");
    doc["outbounds"].as_array_mut().unwrap().extend([xhttp, ws]);
    let s = json!([doc]).to_string();
    for value in [s.clone(), STANDARD.encode(&s)] {
        let list = parse(&value).unwrap();
        assert_eq!((list.items.len(), list.skipped), (3, 0));
        let c = fixture_config(
            &list.items[0].out,
            false,
            &crate::checks::Gateway::new().unwrap(),
        );
        assert_eq!(c["inbounds"][0]["listen"], "127.0.0.1");
        assert!(c.get("routing").is_none());
        assert_eq!(c["outbounds"][0]["tls"]["reality"]["enabled"], true);
        assert_eq!(
            list.items[2].out["transport"]["headers"]["Host"],
            "example.org"
        );
    }
}
#[test]
fn xray_unsafe_or_incomplete() {
    for (field, v) in [
        ("/outbounds/0/streamSettings/security", json!("none")),
        ("/outbounds/0/settings/vnext/0/port", json!(65536)),
        (
            "/outbounds/0/streamSettings/realitySettings/publicKey",
            json!("bad"),
        ),
        ("/outbounds/0/settings/vnext/0/users/0/id", json!("bad")),
    ] {
        let mut doc = xray_fixture();
        *doc.pointer_mut(field).unwrap() = v;
        assert!(parse(&doc.to_string()).is_err());
    }
    let mut doc = xray_fixture();
    doc["outbounds"][0]["streamSettings"]["realitySettings"]["allowInsecure"] = json!(true);
    assert!(parse(&doc.to_string()).is_err());
    let mut doc = xray_fixture();
    doc["outbounds"][0]["proxySettings"] = json!({"tag":"chain"});
    assert!(parse(&doc.to_string()).is_err());
}
#[test]
fn clipboard_and_base64() {
    for addr in [
        "\u{200b}https://example.org/x\u{feff}",
        "[https://example.org/x](https://example.org/x)",
        "<https://example.org/x>",
        "HTTPS://example.org/x",
    ] {
        assert_eq!(source(addr).unwrap(), "https://example.org/x")
    }
    assert!(source("https://example.org/x https://example.org/y").is_err());
    let b = STANDARD.encode(format!(
        "\u{feff}{KEY}\r\nhy2://sample@example.org:443?sni=example.org#Demo"
    ));
    let v = format!("#profile-title: Test\r\n{}\r\n{}", &b[..55], &b[55..]);
    assert_eq!(parse(&v).unwrap().items.len(), 2);
    assert!(parse("<html></html>")
        .err()
        .unwrap()
        .contains("веб-страница"));
}

#[test]
fn json_subscription_envelopes() {
    let wrapped = json!({"configs":[KEY, "https://example.org/other",xray_fixture(),"ss://aes-256-gcm:sample@127.0.0.1:33874#Local"]});
    let list = parse(&wrapped.to_string()).unwrap();
    assert_eq!((list.items.len(), list.skipped), (3, 1));
    let raw = json!([KEY, "trojan://demo@example.org:443"]);
    let list = parse(&STANDARD.encode(raw.to_string())).unwrap();
    assert_eq!(list.items.len(), 2);
    assert!(parse(&json!({"data":["https://example.org/token"]}).to_string()).is_err());
}
#[test]
fn gateway_routed_in_both_modes() {
    let p = parse(KEY).unwrap();
    for tun in [true, false] {
        let cfg = fixture_config(
            &p.items[0].out,
            tun,
            &crate::checks::Gateway::new().unwrap(),
        );
        assert_eq!(cfg["route"]["final"], "proxy");
        assert_eq!(cfg["outbounds"].as_array().unwrap().len(), 2);
        assert_eq!(cfg["inbounds"][1]["listen"], "127.0.0.1");
        assert_eq!(cfg["inbounds"][1]["users"].as_array().unwrap().len(), 1);
        assert_ne!(cfg["inbounds"][1]["listen_port"], 20808);
    }
}

#[test]
#[ignore = "LETO_CORE: validate only, do not set proxy or bring up TUN"]
fn verify_desktop_modes() {
    use crate::{
        checks::Gateway,
        policy::{Metadata, Mode, Settings},
    };
    let profiles = parse(&examples().join("\n")).unwrap();
    let mut cases = 0;
    for (mode, auto) in [
        (Mode::All, false),
        (Mode::Except, false),
        (Mode::Only, false),
        (Mode::Only, true),
        (Mode::Manual, true),
        (Mode::System, false),
    ] {
        let opts = Settings {
            mode,
            apps: vec![r"C:\Program Files\Browser (x64)\browser.exe".into()],
            auto,
            ru: true,
            personal: true,
            tfo: true,
            mux: true,
            routes: true,
            ..Default::default()
        };
        let meta = Metadata {
            routing: format!(
                "happ://routing/onadd/{}",
                STANDARD.encode(
                    json!({"ProxySites":["domain:example.org"],"BlockIp":["192.0.2.1/32"]})
                        .to_string()
                )
            ),
            ..Default::default()
        };
        let alt = profiles
            .items
            .iter()
            .skip(1)
            .take(5)
            .map(|p| p.out.clone())
            .collect::<Vec<_>>();
        let cfg = config(
            &profiles.items[0].out,
            &alt,
            &opts,
            &meta,
            &Gateway::new().unwrap(),
        )
        .unwrap();
        assert_ne!(cfg["route"]["rules"][0]["outbound"], "direct");
        assert!(!cfg.to_string().contains("gstatic"));
        if mode == Mode::System {
            assert_eq!(cfg["inbounds"][0]["set_system_proxy"], true);
        }
        if auto {
            assert_eq!(
                cfg["outbounds"].as_array().unwrap().last().unwrap()["type"],
                "urltest"
            );
        }
        assert!(core("check", cfg).wait().unwrap().success(), "{mode:?}");
        cases += 1;
    }
    assert_eq!(cases, 6);
}
#[test]
fn import_upper_bound() {
    let text = "socks5://127.0.0.1:8080#Demo\n";
    assert_eq!(parse(&text.repeat(2048)).unwrap().items.len(), 2048);
    assert!(parse(&text.repeat(2049)).is_err());
}

/// Exercise the Windows process resolver via a mixed loopback input. The test
/// swaps only the OS ingress and DNS server; keep the real split routing rules.
/// No TUN, elevation, external target, or global proxy modification.
#[cfg(windows)]
#[test]
#[ignore = "LETO_CORE, Windows process lookup via loopback mixed proxy"]
fn windows_process_routes() {
    use crate::{
        checks::Gateway,
        policy::{Metadata, Mode, Settings},
    };
    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    for (mode, match_self, want_proxy) in [
        (Mode::Only, true, true),
        (Mode::Only, false, false),
        (Mode::Except, true, false),
        (Mode::Except, false, true),
    ] {
        let direct = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
        for l in [&direct, &proxy] {
            l.set_nonblocking(true).unwrap();
        }
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let myself = std::env::current_exe().unwrap();
        let app = if match_self {
            myself
                .to_string_lossy()
                .trim_start_matches(r"\\?\")
                .to_string()
        } else {
            r"C:\Leto-test\not-selected.exe".into()
        };
        let opts = Settings {
            mode,
            lan: false,
            apps: vec![app],
            ..Default::default()
        };
        let out = json!({"type":"socks","server":"127.0.0.1","server_port":proxy.local_addr().unwrap().port(),"version":"5"});
        let mut cfg = config(
            &out,
            &[],
            &opts,
            &Metadata::default(),
            &Gateway::new().unwrap(),
        )
        .unwrap();
        cfg["inbounds"][0] =
            json!({"type":"mixed","tag":"desktop","listen":"127.0.0.1","listen_port":port});
        cfg["dns"] = json!({"servers":[{"type":"local","tag":"local"}]});
        cfg["route"]["auto_detect_interface"] = json!(false);
        let mut child = Child(core("run", cfg));
        let began = std::time::Instant::now();
        let mut client = loop {
            assert!(child.0.try_wait().unwrap().is_none(), "core quit");
            if let Ok(s) = TcpStream::connect_timeout(
                &([127, 0, 0, 1], port).into(),
                Duration::from_millis(150),
            ) {
                break s;
            }
            assert!(
                began.elapsed() < Duration::from_secs(8),
                "timeout waiting for local mixed input"
            );
            thread::sleep(Duration::from_millis(40));
        };
        let dest = direct.local_addr().unwrap();
        write!(
            client,
            "CONNECT {dest} HTTP/1.1\r\nHost: {dest}\r\n\r\nping"
        )
        .unwrap();
        let started = std::time::Instant::now();
        let via_proxy = loop {
            if direct.accept().is_ok() {
                break false;
            }
            if proxy.accept().is_ok() {
                break true;
            }
            assert!(started.elapsed() < Duration::from_secs(5), "no local route");
            thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(
            via_proxy, want_proxy,
            "mode={mode:?}, match_self={match_self}"
        );
    }
}

/// A real, local VLESS + XHTTP/TLS tunnel. The CA is injected only into this
/// isolated test client; no trust store or network interface is changed.
#[test]
#[ignore = "LETO_CORE + LETO_XRAY + LETO_TLS"]
fn xhttp_local_roundtrip() {
    use crate::{
        checks::Gateway,
        policy::{Metadata, Mode, Settings},
    };
    struct Proc(std::process::Child);
    impl Drop for Proc {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    fn xray(config: serde_json::Value) -> Proc {
        let mut p = Command::new(std::env::var("LETO_XRAY").unwrap())
            .args(["run", "-c", "stdin:"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        p.stdin
            .take()
            .unwrap()
            .write_all(config.to_string().as_bytes())
            .unwrap();
        Proc(p)
    }
    fn wait(port: u16) -> TcpStream {
        let t = std::time::Instant::now();
        loop {
            if let Ok(s) = TcpStream::connect_timeout(
                &([127, 0, 0, 1], port).into(),
                Duration::from_millis(150),
            ) {
                return s;
            }
            assert!(
                t.elapsed() < Duration::from_secs(8),
                "timeout waiting for local core"
            );
            thread::sleep(Duration::from_millis(40));
        }
    }
    let dir = std::path::PathBuf::from(std::env::var_os("LETO_TLS").unwrap());
    let cert = dir.join("peer.pem");
    let key = dir.join("peer.key");
    let ca = dir.join("ca.pem");
    let free = || {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    };
    let service = TcpListener::bind("127.0.0.1:0").unwrap();
    service.set_nonblocking(true).unwrap();
    let target = service.local_addr().unwrap();
    let uuid = "11111111-2222-4333-8444-555555555555";
    let xport = free();
    let server = json!({"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":xport,"protocol":"vless",
        "settings":{"clients":[{"id":uuid}],"decryption":"none"},
        "streamSettings":{"network":"xhttp","security":"tls","xhttpSettings":{"path":"/demo"},
            "tlsSettings":{"certificates":[{"certificateFile":cert,"keyFile":key}]}}}],
        "outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1/32"],"port":target.port(),"network":"tcp"}]}}]});
    let _server = xray(server);
    drop(wait(xport));
    let key=format!("vless://{uuid}@127.0.0.1:{xport}?security=tls&sni=localhost&type=xhttp&path=%2Fdemo&host=localhost&mode=packet-up");
    let out = parse(&key).unwrap().items.remove(0).out;
    let opts = Settings {
        mode: Mode::Manual,
        lan: false,
        ..Default::default()
    };
    let mut cfg = config(
        &out,
        &[],
        &opts,
        &Metadata::default(),
        &Gateway::new().unwrap(),
    )
    .unwrap();
    let port = free();
    cfg["inbounds"][0]["listen_port"] = json!(port);
    let mut side = crate::bridge::split(&mut cfg, r"C:\VPN\xray.exe")
        .unwrap()
        .unwrap();
    let tls = &mut side["outbounds"][0]["streamSettings"]["tlsSettings"];
    tls["disableSystemRoot"] = json!(true);
    tls["certificates"] = json!([{"usage":"verify","certificateFile":ca}]);
    let sport = side["inbounds"][0]["port"].as_u64().unwrap() as u16;
    let _side = xray(side);
    drop(wait(sport));
    let _ingress = Proc(core("run", cfg));
    let mut client = wait(port);
    client
        .set_read_timeout(Some(Duration::from_secs(6)))
        .unwrap();
    write!(
        client,
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\nping"
    )
    .unwrap();
    let start = std::time::Instant::now();
    let mut peer = loop {
        if let Ok((s, _)) = service.accept() {
            break s;
        }
        assert!(
            start.elapsed() < Duration::from_secs(8),
            "no XHTTP connection"
        );
        thread::sleep(Duration::from_millis(20));
    };
    peer.set_nonblocking(false).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    let mut data = [0u8; 4];
    peer.read_exact(&mut data).unwrap();
    assert_eq!(&data, b"ping");
    peer.write_all(b"pong").unwrap();
    let mut header = Vec::new();
    let mut b = [0; 1];
    while !header.ends_with(b"\r\n\r\n") {
        client.read_exact(&mut b).unwrap();
        header.push(b[0]);
        assert!(header.len() < 2048);
    }
    client.read_exact(&mut data).unwrap();
    assert_eq!(&data, b"pong");
}

#[test]
fn active_url_is_one_exact_public_host() {
    use crate::policy::browser_host;
    for (input, host) in [
        ("https://vverh-app.er.ru/", "vverh-app.er.ru"),
        ("https://ideputat.er.ru/profile", "ideputat.er.ru"),
        ("https://www.gosuslugi.ru/auth", "www.gosuslugi.ru"),
        ("https://yandex.ru/search/?text=test", "yandex.ru"),
        (
            "HTTP://WWW.Example.org.:8080/path/@name?token=secret#secret",
            "www.example.org",
        ),
        ("пример.рф:443/путь", "xn--e1afmkfd.xn--p1ai"),
        (
            "xn--e1afmkfd.xn--p1ai/path?q=https://other.example",
            "xn--e1afmkfd.xn--p1ai",
        ),
    ] {
        assert_eq!(browser_host(input).as_deref(), Some(host));
    }
    for bad in [
        "https://login:pw@host.org",
        "chrome://settings/privacy",
        "edge://newtab",
        "browser://newtab",
        "about:config",
        "file:///C:/test.doc",
        "view-source:https://example.org",
        "data:text/html,test",
        "javascript:alert(1)",
        "ftp://host.net",
        "https:///host.net",
        "https://x.ru:0",
        "yandex.ru:99999",
        "*.ru",
        "site.ru other.org",
        "[a.ru](a.ru)",
        "localhost",
        "127.0.0.1",
        "[::1]",
        "bad..host",
        "search phrase",
        "/test.ru",
        "https://name.local",
        "http://host.com\\@other.org",
        "x.ru\ny.ru",
        "https://a.org:foo",
        "example.com..",
    ] {
        assert!(browser_host(bad).is_none(), "{bad}");
    }
}

#[test]
fn site_edits_are_atomic_and_compatible() {
    use crate::policy::{Mode, Settings};
    let old = Settings {
        mode: Mode::Manual,
        installation: "fixture".into(),
        auto: true,
        ..Default::default()
    };
    let off = old.edit_host("www.example.org", false, false).unwrap();
    assert!(!off.personal && !off.ru);
    let next = off.edit_host("www.example.org", false, true).unwrap();
    let mut loaded: Settings = serde_json::from_slice(&serde_json::to_vec(&next).unwrap()).unwrap();
    assert_eq!(loaded.direct_hosts.len(), 3);
    assert_eq!(loaded.direct_hosts[2], "www.example.org");
    assert!(loaded.personal && loaded.auto && !loaded.ru);
    assert_eq!(loaded.mode, Mode::Manual);
    assert_eq!(loaded.installation, "fixture");
    for h in next.direct_hosts.iter() {
        loaded = loaded.edit_host(h, true, false).unwrap();
    }
    assert!(loaded.direct_hosts.is_empty() && !loaded.personal);
    assert_eq!(old.direct_hosts.len(), 2);
    loaded.direct_hosts = (0..128).map(|i| format!("site{i}.example")).collect();
    assert!(loaded.edit_host("extra.example", false, true).is_err());
    assert!(!loaded.personal);
    assert_eq!(loaded.direct_hosts.len(), 128);
}

/// The direct destination and fake SOCKS peer are independent loopback
/// listeners. Resolve test names inside sing-box without using public DNS.
#[test]
#[ignore = "LETO_CORE: only local listeners"]
fn personal_domain_routes_include_only_its_subdomains() {
    use crate::{
        checks::Gateway,
        policy::{Metadata, Mode, Settings},
    };
    struct Guard(std::process::Child);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let bind = || TcpListener::bind("127.0.0.1:0").unwrap();
    let direct = bind();
    let proxy = bind();
    for l in [&direct, &proxy] {
        l.set_nonblocking(true).unwrap();
    }
    let host = "app.example.org";
    let initial = Settings {
        mode: Mode::Manual,
        lan: false,
        direct_hosts: vec![],
        ..Default::default()
    };
    let saved = "www.app.example.org";
    let added = initial.edit_host(saved, false, true).unwrap();
    let removed = added.edit_host(saved, true, false).unwrap();
    let priority = Settings {
        routes: true,
        ..added.clone()
    };
    let meta = Metadata {
        routing: STANDARD.encode(r#"{"ProxySites":["domain:example.org"]}"#),
        ..Default::default()
    };
    for (opts, domain, want_direct) in [
        (&initial, host, false),
        (&added, host, true),
        (&added, saved, true),
        (&added, "cdn.app.example.org", true),
        (&priority, "api.app.example.org", true),
        (&added, "notapp.example.org", false),
        (&added, "example.org", false),
        (&added, "other.example.org", false),
        (&removed, host, false),
        (&removed, "cdn.app.example.org", false),
    ] {
        let out = json!({"type":"socks","server":"127.0.0.1","server_port":proxy.local_addr().unwrap().port()});
        let mut cfg = config(&out, &[], opts, &meta, &Gateway::new().unwrap()).unwrap();
        let addr = bind().local_addr().unwrap();
        cfg["inbounds"][0]["listen_port"] = json!(addr.port());
        cfg["dns"]["servers"] =
            json!([{"type":"hosts","tag":"local","predefined":{(domain):["127.0.0.1"]}}]);
        let mut child = Guard(core("run", cfg));
        let now = std::time::Instant::now();
        let mut c = loop {
            if let Ok(stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(100)) {
                break stream;
            }
            assert!(child.0.try_wait().unwrap().is_none() && now.elapsed().as_secs() < 8);
            thread::sleep(Duration::from_millis(40));
        };
        let port = direct.local_addr().unwrap().port();
        write!(
            c,
            "CONNECT {domain}:{port} HTTP/1.1\r\nHost: {domain}:{port}\r\n\r\nping"
        )
        .unwrap();
        let via_direct = loop {
            if direct.accept().is_ok() {
                break true;
            }
            if proxy.accept().is_ok() {
                break false;
            }
            assert!(now.elapsed().as_secs() < 10, "no route");
            thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(via_direct, want_direct, "{domain}");
    }
}
