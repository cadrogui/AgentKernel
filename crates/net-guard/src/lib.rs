#![forbid(unsafe_code)]
//! Guarda pura anti-SSRF (ADR-0032 y ADR-0076 §5): valida que cada dirección IP a la que se
//! conectaría un cliente sea pública en Internet, salvo rangos explícitamente permitidos.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use ipnet::IpNet;

/// Error de la guarda de direcciones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddrGuardError {
    /// Al menos una dirección resuelta no es pública ni pertenece a `allow`.
    Blocked(IpAddr),
    /// El conjunto de direcciones resueltas está vacío.
    NoAddress,
}

impl fmt::Display for AddrGuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Blocked(ip) => write!(f, "destino bloqueado: {ip} no es una dirección pública"),
            Self::NoAddress => f.write_str("el host no resolvió a ninguna dirección"),
        }
    }
}

impl std::error::Error for AddrGuardError {}

/// Todas las direcciones tienen que estar permitidas: una sola bloqueada rechaza el destino
/// (un DNS que devuelve una pública y una privada no sirve para esquivar la guarda).
pub fn check_addrs(addrs: &[SocketAddr], allow: &[IpNet]) -> Result<(), AddrGuardError> {
    if addrs.is_empty() {
        return Err(AddrGuardError::NoAddress);
    }
    for addr in addrs {
        check_ip(addr.ip(), allow)?;
    }
    Ok(())
}

/// Comprueba una sola dirección IP contra la lista explícita `allow` y [`is_public`].
pub fn check_ip(ip: IpAddr, allow: &[IpNet]) -> Result<(), AddrGuardError> {
    if allow.iter().any(|net| net.contains(&ip)) || is_public(ip) {
        Ok(())
    } else {
        Err(AddrGuardError::Blocked(ip))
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
    // Solo se aceptan direcciones Global Unicast (2000::/3, RFC 4291 §2.4).
    // Esto rechaza automáticamente ::, ::1, multicast (ff00::/8), ULA (fc00::/7),
    // link-local (fe80::/10), site-local (fec0::/10), NAT64 (64:ff9b::/96 y /48),
    // discard (100::/64), SIIT (::ffff:0:0/96), IPv4-compatible (::/96),
    // SRv6 interno (5f00::/16, RFC 9602) y espacio IETF no asignado.
    if (segments[0] & 0xe000) != 0x2000 {
        return false;
    }
    !(
        // 2001::/23 (Teredo, ORCHID, benchmarking...) y documentación 2001:db8::/32 (RFC 3849)
        (segments[0] == 0x2001 && (segments[1] < 0x200 || segments[1] == 0xdb8))
            // 6to4 2002::/16: embebe una IPv4 arbitraria
            || segments[0] == 0x2002
            // Documentación 3fff::/20 (RFC 9637)
            || (segments[0] == 0x3fff && (segments[1] & 0xf000) == 0)
    )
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
            "3fff::1",
            "3fff:0fff:ffff:ffff:ffff:ffff:ffff:ffff",
            "5f00::1",
            "0200::1",
            "1fff:ffff::1",
            "4000::1",
        ] {
            assert!(!is_public(ip(blocked)), "{blocked} debía bloquearse");
            assert_eq!(
                check_ip(ip(blocked), &[]),
                Err(AddrGuardError::Blocked(ip(blocked)))
            );
        }
        for public in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2000::1",
            "2606:4700::1111",
            "3fff:1000::1",
            "::ffff:1.1.1.1",
        ] {
            assert!(is_public(ip(public)), "{public} es pública");
            assert_eq!(check_ip(ip(public), &[]), Ok(()));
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
            Err(AddrGuardError::Blocked(ip("10.0.0.5")))
        );
        assert_eq!(check_addrs(&[], &[]), Err(AddrGuardError::NoAddress));
    }
}
