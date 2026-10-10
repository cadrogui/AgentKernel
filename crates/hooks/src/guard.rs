//! Guarda SSRF (ADR-0032): validación de la URL y de cada IP a la que se conectaría el
//! despachador. Por defecto solo se permiten direcciones públicas; la allowlist de configuración
//! habilita rangos explícitos.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use ipnet::IpNet;
use reqwest::Url;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GuardError {
    #[error("URL inválida")]
    InvalidUrl,
    #[error("esquema no permitido (solo https{})", if *.0 { " o http" } else { "" })]
    Scheme(bool),
    #[error("la URL no puede llevar usuario ni contraseña")]
    Credentials,
    #[error("la URL no puede llevar fragmento")]
    Fragment,
    #[error("destino bloqueado: {0} no es una dirección pública")]
    Blocked(IpAddr),
    #[error("el host no resolvió a ninguna dirección")]
    NoAddress,
}

/// Validación sintáctica: esquema, host presente, sin credenciales ni fragmento.
pub fn check_url(raw: &str, allow_http: bool) -> Result<Url, GuardError> {
    if raw.len() > 2048 {
        return Err(GuardError::InvalidUrl);
    }
    let url = Url::parse(raw).map_err(|_| GuardError::InvalidUrl)?;
    match url.scheme() {
        "https" => {}
        "http" if allow_http => {}
        _ => return Err(GuardError::Scheme(allow_http)),
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(GuardError::Credentials);
    }
    if url.fragment().is_some() {
        return Err(GuardError::Fragment);
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err(GuardError::InvalidUrl);
    }
    Ok(url)
}

/// IP literal del host, si la URL la tiene (`[::1]` sin corchetes).
pub fn literal_ip(url: &Url) -> Option<IpAddr> {
    url.host_str()?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .ok()
}

/// Validación al registrar (`akctl hooks add`): sintaxis y, si el host es una IP literal, la
/// guarda. Un nombre de host se verifica en cada entrega, después de resolverlo.
pub fn check_destination(raw: &str, allow_http: bool, allow: &[IpNet]) -> Result<Url, GuardError> {
    let url = check_url(raw, allow_http)?;
    if let Some(ip) = literal_ip(&url) {
        check_ip(ip, allow)?;
    }
    Ok(url)
}

/// Todas las direcciones tienen que estar permitidas: una sola bloqueada rechaza el destino
/// (un DNS que devuelve una pública y una privada no sirve para esquivar la guarda).
pub fn check_addrs(addrs: &[SocketAddr], allow: &[IpNet]) -> Result<(), GuardError> {
    if addrs.is_empty() {
        return Err(GuardError::NoAddress);
    }
    for addr in addrs {
        check_ip(addr.ip(), allow)?;
    }
    Ok(())
}

pub fn check_ip(ip: IpAddr, allow: &[IpNet]) -> Result<(), GuardError> {
    if allow.iter().any(|net| net.contains(&ip)) || is_public(ip) {
        Ok(())
    } else {
        Err(GuardError::Blocked(ip))
    }
}

/// Dirección enrutable en Internet: fuera de loopback, privadas, link-local (metadata de nube
/// incluida), CGNAT, documentación, multicast y demás rangos especiales.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || a == 0
        // CGNAT 100.64.0.0/10
        || (a == 100 && (64..=127).contains(&b))
        // 192.0.0.0/24 (IETF) y 192.88.99.0/24 (6to4 relay)
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 88 && c == 99)
        // Benchmarking 198.18.0.0/15
        || (a == 198 && (b == 18 || b == 19))
        // Reservado 240.0.0.0/4
        || a >= 240)
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_v4(v4);
    }
    let segments = ip.segments();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        // SIIT ::ffff:0:a.b.c.d (::ffff:0:0/96)
        || (segments[..4].iter().all(|s| *s == 0) && segments[4] == 0xffff && segments[5] == 0)
        // IPv4-compatible (::a.b.c.d, obsoleta)
        || (segments[..6].iter().all(|s| *s == 0))
        // ULA fc00::/7 (incluye la metadata fd00:ec2::254)
        || (segments[0] & 0xfe00) == 0xfc00
        // Link-local fe80::/10 y site-local fec0::/10
        || (segments[0] & 0xffc0) == 0xfe80
        || (segments[0] & 0xffc0) == 0xfec0
        // NAT64 64:ff9b::/96 y 64:ff9b:1::/48
        || (segments[0] == 0x64 && segments[1] == 0xff9b)
        // Discard 100::/64
        || (segments[0] == 0x100 && segments[1..4].iter().all(|s| *s == 0))
        // 2001::/23 (Teredo, ORCHID, benchmarking...) y documentación 2001:db8::/32
        || (segments[0] == 0x2001 && segments[1] < 0x200)
        || (segments[0] == 0x2001 && segments[1] == 0xdb8)
        // 6to4 2002::/16: embebe una IPv4 arbitraria
        || segments[0] == 0x2002)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn blocks_internal_and_metadata_addresses() {
        for blocked in [
            "127.0.0.1",
            "127.255.255.254",
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "169.254.169.254",
            "169.254.0.1",
            "100.64.0.1",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "192.0.2.10",
            "198.18.0.1",
            "240.0.0.1",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:0:7f00:1",
            "::ffff:0:808:808",
            "::127.0.0.1",
            "fd00:ec2::254",
            "fc00::1",
            "fe80::1",
            "ff02::1",
            "64:ff9b::7f00:1",
            "2001:db8::1",
            "2002:7f00:1::1",
            "2001::1",
        ] {
            assert!(!is_public(ip(blocked)), "{blocked} debía bloquearse");
            assert_eq!(
                check_ip(ip(blocked), &[]),
                Err(GuardError::Blocked(ip(blocked)))
            );
        }
        for public in ["1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700::1111"] {
            assert!(is_public(ip(public)), "{public} es pública");
        }
    }

    #[test]
    fn allowlist_opens_explicit_ranges_only() {
        let allow: Vec<IpNet> = vec!["127.0.0.1/32".parse().unwrap()];
        assert!(check_ip(ip("127.0.0.1"), &allow).is_ok());
        assert!(check_ip(ip("127.0.0.2"), &allow).is_err());
        assert!(check_ip(ip("169.254.169.254"), &allow).is_err());
    }

    #[test]
    fn one_blocked_address_rejects_the_destination() {
        let addrs: Vec<SocketAddr> = vec![
            "1.1.1.1:443".parse().unwrap(),
            "10.0.0.5:443".parse().unwrap(),
        ];
        assert_eq!(
            check_addrs(&addrs, &[]),
            Err(GuardError::Blocked(ip("10.0.0.5")))
        );
        assert_eq!(check_addrs(&[], &[]), Err(GuardError::NoAddress));
    }

    #[test]
    fn url_checks() {
        assert!(check_url("https://hooks.example.com/x?y=1", false).is_ok());
        assert_eq!(
            check_url("http://hooks.example.com/", false),
            Err(GuardError::Scheme(false))
        );
        assert!(check_url("http://hooks.example.com/", true).is_ok());
        for bad in ["ftp://x/", "file:///etc/passwd", "gopher://x/", "no es url"] {
            assert!(check_url(bad, true).is_err(), "{bad}");
        }
        assert_eq!(
            check_url("https://user:pw@hooks.example.com/", false),
            Err(GuardError::Credentials)
        );
        assert_eq!(
            check_url("https://hooks.example.com/#f", false),
            Err(GuardError::Fragment)
        );
        let url = check_url("https://[::1]:8443/", false).unwrap();
        assert_eq!(literal_ip(&url), Some(ip("::1")));
        let url = check_url("https://169.254.169.254/latest", false).unwrap();
        assert_eq!(literal_ip(&url), Some(ip("169.254.169.254")));
    }
}
