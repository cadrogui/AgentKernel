//! Tests del lector puro de `ClientHello` (bytes armados a mano y propiedades con `proptest`).

mod common;

use ak_egress_proxy::config::DEFAULT_CLIENT_HELLO_MAX_BYTES;
use ak_egress_proxy::{ClientHelloReader, FeedStatus, TlsHelloError, parse_client_hello};
use common::{
    ClientHelloBuilder, encode_alpn_extension, encode_sni_extension, wrap_in_tls_records,
};
use proptest::prelude::*;

#[test]
fn valid_client_hello_parses_sni() {
    let bytes = ClientHelloBuilder::default()
        .with_sni("permitido.example")
        .build_single_record();
    let info = parse_client_hello(&bytes, DEFAULT_CLIENT_HELLO_MAX_BYTES).unwrap();
    assert_eq!(info.sni, "permitido.example");
    assert!(info.alpn.is_empty());
}

#[test]
fn valid_client_hello_split_at_every_possible_position_and_byte_by_byte() {
    let bytes = ClientHelloBuilder::default()
        .with_sni("permitido.example")
        .with_alpn(&[b"h2", b"http/1.1"])
        .with_extension(0x0a0a, vec![0x00]) // GREASE
        .with_extension(0x0015, vec![0x00; 64]) // padding
        .build_single_record();
    let expected = parse_client_hello(&bytes, DEFAULT_CLIENT_HELLO_MAX_BYTES).unwrap();

    // Una lectura por byte.
    let mut reader = ClientHelloReader::new(DEFAULT_CLIENT_HELLO_MAX_BYTES);
    let mut final_info = None;
    for (i, b) in bytes.iter().enumerate() {
        match reader.feed(&[*b]).unwrap() {
            FeedStatus::NeedMore => assert!(i + 1 < bytes.len()),
            FeedStatus::Complete { info, consumed } => {
                assert_eq!(i + 1, bytes.len());
                assert_eq!(consumed, bytes.len());
                final_info = Some(info);
            }
        }
    }
    assert_eq!(final_info.unwrap(), expected);

    // Cada posición de corte en dos lecturas.
    for split in 1..bytes.len() {
        let mut r = ClientHelloReader::new(DEFAULT_CLIENT_HELLO_MAX_BYTES);
        assert_eq!(r.feed(&bytes[..split]).unwrap(), FeedStatus::NeedMore);
        let FeedStatus::Complete { info, consumed } = r.feed(&bytes[split..]).unwrap() else {
            panic!("debió completar en split={split}");
        };
        assert_eq!(info, expected);
        assert_eq!(consumed, bytes.len());
    }
}

#[test]
fn valid_client_hello_split_across_two_tls_records() {
    let builder = ClientHelloBuilder::default()
        .with_sni("permitido.example")
        .with_extension(0x0015, vec![0u8; 200]);
    let hs = builder.build_handshake();
    let half = hs.len() / 2;
    let records = wrap_in_tls_records(0x16, 0x0303, &hs, half);
    let info = parse_client_hello(&records, DEFAULT_CLIENT_HELLO_MAX_BYTES).unwrap();
    assert_eq!(info.sni, "permitido.example");
}

#[test]
fn rejects_client_hello_larger_than_32_kib() {
    // 32 KiB + relleno en 3 registros TLS válidos (cada uno <= 16384 B), sin repetir tipos de extensión.
    let builder = ClientHelloBuilder::default()
        .with_sni("permitido.example")
        .with_extension(0x0015, vec![0u8; 33_000]);
    let records = builder.build_records(16_384);
    assert_eq!(
        parse_client_hello(&records, DEFAULT_CLIENT_HELLO_MAX_BYTES),
        Err(TlsHelloError::TooLarge)
    );
}

#[test]
fn rejects_client_hello_legacy_version_out_of_range() {
    for valid_ver in [0x0301u16, 0x0302, 0x0303] {
        let mut b = ClientHelloBuilder::default().with_sni("permitido.example");
        b.client_version = valid_ver;
        let rec = b.build_single_record();
        assert_eq!(
            parse_client_hello(&rec, DEFAULT_CLIENT_HELLO_MAX_BYTES)
                .unwrap()
                .sni,
            "permitido.example"
        );
    }

    for bad_ver in [0x0300u16, 0x0000, 0x0304, 0xffff] {
        let mut b = ClientHelloBuilder::default().with_sni("permitido.example");
        b.client_version = bad_ver;
        let rec = b.build_single_record();
        assert_eq!(
            parse_client_hello(&rec, DEFAULT_CLIENT_HELLO_MAX_BYTES),
            Err(TlsHelloError::InvalidClientVersion(bad_ver)),
            "legacy_version 0x{bad_ver:04x} debía rechazarse"
        );
    }
}

#[test]
fn rejects_any_duplicate_extension_type() {
    for ext_type in [0x0010u16, 0x0015, 0x002b, 0x0029, 0x9999] {
        let data = if ext_type == 0x0010 {
            encode_alpn_extension(&[b"h2"])
        } else {
            vec![0x01, 0x02]
        };
        let rec = ClientHelloBuilder::default()
            .with_sni("permitido.example")
            .with_extension(ext_type, data.clone())
            .with_extension(ext_type, data)
            .build_single_record();
        assert_eq!(
            parse_client_hello(&rec, DEFAULT_CLIENT_HELLO_MAX_BYTES),
            Err(TlsHelloError::DuplicateExtension(ext_type)),
            "extensión duplicada 0x{ext_type:04x} debía rechazarse"
        );
    }
}

#[test]
fn rejects_record_length_zero_and_over_16384() {
    let zero_rec = [0x16, 0x03, 0x01, 0x00, 0x00];
    assert_eq!(
        parse_client_hello(&zero_rec, DEFAULT_CLIENT_HELLO_MAX_BYTES),
        Err(TlsHelloError::InvalidRecordLength(0))
    );

    let mut over_rec = vec![0x16, 0x03, 0x01, 0x40, 0x01]; // 16385
    over_rec.extend_from_slice(&[0u8; 16]);
    assert_eq!(
        parse_client_hello(&over_rec, DEFAULT_CLIENT_HELLO_MAX_BYTES),
        Err(TlsHelloError::InvalidRecordLength(16_385))
    );
}

#[test]
fn rejects_record_version_out_of_range() {
    for bad_ver in [0x0200u16, 0x0304, 0x0400, 0x0000] {
        let mut bytes = ClientHelloBuilder::default()
            .with_sni("permitido.example")
            .build_single_record();
        bytes[1..3].copy_from_slice(&bad_ver.to_be_bytes());
        assert_eq!(
            parse_client_hello(&bytes, DEFAULT_CLIENT_HELLO_MAX_BYTES),
            Err(TlsHelloError::InvalidRecordVersion(bad_ver))
        );
    }
}

#[test]
fn rejects_wrong_record_type_and_interleaved_non_handshake_record() {
    for bad_type in [0x14u8, 0x15, 0x17, 0x80, 0x47] {
        let mut bytes = ClientHelloBuilder::default()
            .with_sni("permitido.example")
            .build_single_record();
        bytes[0] = bad_type;
        assert_eq!(
            parse_client_hello(&bytes, DEFAULT_CLIENT_HELLO_MAX_BYTES),
            Err(TlsHelloError::InvalidRecordType(bad_type))
        );
    }

    // Registro 1: primera mitad del handshake; registro 2: ChangeCipherSpec (0x14) intercalado.
    let hs = ClientHelloBuilder::default()
        .with_sni("permitido.example")
        .build_handshake();
    let mid = hs.len() / 2;
    let mut mixed = wrap_in_tls_records(0x16, 0x0301, &hs[..mid], mid);
    mixed.extend_from_slice(&[0x14, 0x03, 0x01, 0x00, 0x01, 0x01]);
    mixed.extend_from_slice(&wrap_in_tls_records(0x16, 0x0301, &hs[mid..], hs.len()));
    assert_eq!(
        parse_client_hello(&mixed, DEFAULT_CLIENT_HELLO_MAX_BYTES),
        Err(TlsHelloError::InvalidRecordType(0x14))
    );
}

#[test]
fn rejects_non_client_hello_handshake_type() {
    let mut b = ClientHelloBuilder::default().with_sni("permitido.example");
    b.handshake_type = 0x02; // ServerHello
    let bytes = b.build_single_record();
    assert_eq!(
        parse_client_hello(&bytes, DEFAULT_CLIENT_HELLO_MAX_BYTES),
        Err(TlsHelloError::NotClientHello(0x02))
    );
}

#[test]
fn rejects_trailing_bytes_inside_last_record_and_after_record() {
    let hs = ClientHelloBuilder::default()
        .with_sni("permitido.example")
        .build_handshake();
    let mut hs_with_extra = hs.clone();
    hs_with_extra.push(0x00);
    let rec_with_trailing = wrap_in_tls_records(0x16, 0x0301, &hs_with_extra, 16_384);
    assert_eq!(
        parse_client_hello(&rec_with_trailing, DEFAULT_CLIENT_HELLO_MAX_BYTES),
        Err(TlsHelloError::TrailingBytes)
    );

    let mut after_record = wrap_in_tls_records(0x16, 0x0301, &hs, 16_384);
    after_record.extend_from_slice(b"extra");
    assert_eq!(
        parse_client_hello(&after_record, DEFAULT_CLIENT_HELLO_MAX_BYTES),
        Err(TlsHelloError::TrailingBytes)
    );
}

#[test]
fn rejects_inconsistent_internal_vector_lengths() {
    // Helper para envolver un cuerpo Handshake arbitrario en un registro TLS válido.
    let wrap_body = |body: &[u8]| {
        let len = body.len();
        let mut hs = vec![
            0x01,
            ((len >> 16) & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
        ];
        hs.extend_from_slice(body);
        wrap_in_tls_records(0x16, 0x0301, &hs, 16_384)
    };

    // 1. session_id > 32
    let mut b = vec![0x03, 0x03];
    b.extend_from_slice(&[0u8; 32]);
    b.push(33); // inválido (> 32)
    b.extend_from_slice(&[0u8; 40]);
    assert!(matches!(
        parse_client_hello(&wrap_body(&b), DEFAULT_CLIENT_HELLO_MAX_BYTES),
        Err(TlsHelloError::Malformed(_))
    ));

    // 2. cipher_suites impar
    let mut b = vec![0x03, 0x03];
    b.extend_from_slice(&[0u8; 32]);
    b.push(0); // session_id
    b.extend_from_slice(&3u16.to_be_bytes()); // impar
    b.extend_from_slice(&[0x13, 0x01, 0x00]);
    b.push(1);
    b.push(0);
    assert!(matches!(
        parse_client_hello(&wrap_body(&b), DEFAULT_CLIENT_HELLO_MAX_BYTES),
        Err(TlsHelloError::Malformed(_))
    ));

    // 3. compression_methods vacío
    let mut b = vec![0x03, 0x03];
    b.extend_from_slice(&[0u8; 32]);
    b.push(0);
    b.extend_from_slice(&2u16.to_be_bytes());
    b.extend_from_slice(&[0x13, 0x01]);
    b.push(0); // vacío
    assert!(matches!(
        parse_client_hello(&wrap_body(&b), DEFAULT_CLIENT_HELLO_MAX_BYTES),
        Err(TlsHelloError::Malformed(_))
    ));

    // 4. extensions_len no cierra exacto con el cuerpo
    let mut b = vec![0x03, 0x03];
    b.extend_from_slice(&[0u8; 32]);
    b.push(0);
    b.extend_from_slice(&2u16.to_be_bytes());
    b.extend_from_slice(&[0x13, 0x01]);
    b.push(1);
    b.push(0);
    b.extend_from_slice(&10u16.to_be_bytes()); // dice 10 pero solo hay 4
    b.extend_from_slice(&[0u8; 4]);
    assert!(matches!(
        parse_client_hello(&wrap_body(&b), DEFAULT_CLIENT_HELLO_MAX_BYTES),
        Err(TlsHelloError::Malformed(_))
    ));

    // 5. extensión SNI con list_len inconsistente
    let bad_sni = vec![0x00, 0x09, 0x00, 0x00, 0x01, b'a'];
    let rec = ClientHelloBuilder::default()
        .with_extension(0x0000, bad_sni)
        .build_single_record();
    assert!(matches!(
        parse_client_hello(&rec, DEFAULT_CLIENT_HELLO_MAX_BYTES),
        Err(TlsHelloError::Malformed(_))
    ));

    // 6. extensión ALPN con list_len inconsistente
    let bad_alpn = vec![0x00, 0x05, 0x02, b'h', b'2'];
    let rec = ClientHelloBuilder::default()
        .with_sni("permitido.example")
        .with_extension(0x0010, bad_alpn)
        .build_single_record();
    assert!(matches!(
        parse_client_hello(&rec, DEFAULT_CLIENT_HELLO_MAX_BYTES),
        Err(TlsHelloError::Malformed(_))
    ));
}

#[test]
fn sni_missing_duplicate_multiple_trailing_dot_and_uppercase() {
    // Sin bloque de extensiones -> SniMissing.
    let no_ext = ClientHelloBuilder::default()
        .without_extensions()
        .build_single_record();
    assert_eq!(
        parse_client_hello(&no_ext, DEFAULT_CLIENT_HELLO_MAX_BYTES),
        Err(TlsHelloError::SniMissing)
    );

    // Con extensiones pero sin SNI -> SniMissing.
    let no_sni = ClientHelloBuilder::default()
        .with_alpn(&[b"h2"])
        .build_single_record();
    assert_eq!(
        parse_client_hello(&no_sni, DEFAULT_CLIENT_HELLO_MAX_BYTES),
        Err(TlsHelloError::SniMissing)
    );

    // Dos extensiones SNI -> DuplicateSniExtension.
    let dup_sni = ClientHelloBuilder::default()
        .with_sni("permitido.example")
        .with_sni("otro.example")
        .build_single_record();
    assert_eq!(
        parse_client_hello(&dup_sni, DEFAULT_CLIENT_HELLO_MAX_BYTES),
        Err(TlsHelloError::DuplicateSniExtension)
    );

    // Dos entradas en la misma extensión SNI -> MultipleSniEntries.
    let multi_sni = ClientHelloBuilder::default()
        .with_sni_entries(&["permitido.example", "otro.example"])
        .build_single_record();
    assert_eq!(
        parse_client_hello(&multi_sni, DEFAULT_CLIENT_HELLO_MAX_BYTES),
        Err(TlsHelloError::MultipleSniEntries)
    );

    // Punto final -> InvalidSni.
    let trailing_dot = ClientHelloBuilder::default()
        .with_sni("permitido.example.")
        .build_single_record();
    assert!(matches!(
        parse_client_hello(&trailing_dot, DEFAULT_CLIENT_HELLO_MAX_BYTES),
        Err(TlsHelloError::InvalidSni(_))
    ));

    // Mayúsculas -> normaliza a minúsculas ASCII.
    let upper = ClientHelloBuilder::default()
        .with_sni("PERMITIDO.Example")
        .build_single_record();
    let info = parse_client_hello(&upper, DEFAULT_CLIENT_HELLO_MAX_BYTES).unwrap();
    assert_eq!(info.sni, "permitido.example");

    // NameType distinto de 0x00 -> InvalidSni.
    let mut non_host = encode_sni_extension(&["permitido.example"]);
    non_host[2] = 0x01;
    let rec = ClientHelloBuilder::default()
        .with_extension(0x0000, non_host)
        .build_single_record();
    assert!(matches!(
        parse_client_hello(&rec, DEFAULT_CLIENT_HELLO_MAX_BYTES),
        Err(TlsHelloError::InvalidSni(_))
    ));
}

#[test]
fn rejects_every_forbidden_ech_and_esni_extension_code() {
    for code in [
        0xfe0du16, 0xfd00, 0xffce, 0xfe08, 0xfe09, 0xfe0a, 0xfe0b, 0xfe0c,
    ] {
        let rec = ClientHelloBuilder::default()
            .with_sni("permitido.example")
            .with_extension(code, vec![0x00, 0x01])
            .build_single_record();
        assert_eq!(
            parse_client_hello(&rec, DEFAULT_CLIENT_HELLO_MAX_BYTES),
            Err(TlsHelloError::EchForbidden(code)),
            "código 0x{code:04x} debía rechazarse"
        );
    }
}

#[test]
fn alpn_allows_h2_and_http11_only_and_rejects_others() {
    let h2 = ClientHelloBuilder::default()
        .with_sni("permitido.example")
        .with_alpn(&[b"h2"])
        .build_single_record();
    assert_eq!(
        parse_client_hello(&h2, DEFAULT_CLIENT_HELLO_MAX_BYTES)
            .unwrap()
            .alpn,
        vec!["h2"]
    );

    let h1 = ClientHelloBuilder::default()
        .with_sni("permitido.example")
        .with_alpn(&[b"http/1.1"])
        .build_single_record();
    assert_eq!(
        parse_client_hello(&h1, DEFAULT_CLIENT_HELLO_MAX_BYTES)
            .unwrap()
            .alpn,
        vec!["http/1.1"]
    );

    let both = ClientHelloBuilder::default()
        .with_sni("permitido.example")
        .with_alpn(&[b"h2", b"http/1.1"])
        .build_single_record();
    assert_eq!(
        parse_client_hello(&both, DEFAULT_CLIENT_HELLO_MAX_BYTES)
            .unwrap()
            .alpn,
        vec!["h2", "http/1.1"]
    );

    let bad = ClientHelloBuilder::default()
        .with_sni("permitido.example")
        .with_alpn(&[b"h2", b"ssh/2.0"])
        .build_single_record();
    assert_eq!(
        parse_client_hello(&bad, DEFAULT_CLIENT_HELLO_MAX_BYTES),
        Err(TlsHelloError::AlpnNotAllowed)
    );

    // ALPN malformada con protocolo vacío.
    let empty_proto = encode_alpn_extension(&[b""]);
    let bad_empty = ClientHelloBuilder::default()
        .with_sni("permitido.example")
        .with_extension(0x0010, empty_proto)
        .build_single_record();
    assert!(matches!(
        parse_client_hello(&bad_empty, DEFAULT_CLIENT_HELLO_MAX_BYTES),
        Err(TlsHelloError::Malformed(_))
    ));
}

#[test]
fn unknown_extensions_grease_and_padding_are_ignored() {
    let rec = ClientHelloBuilder::default()
        .with_extension(0x0a0a, vec![]) // GREASE
        .with_sni("permitido.example")
        .with_extension(0x002b, vec![0x02, 0x03, 0x04]) // supported_versions
        .with_extension(0x0033, vec![0x00; 1200]) // key_share grande (tipo poscuántico)
        .with_extension(0xfafa, vec![0x01]) // GREASE
        .with_extension(0x0015, vec![0x00; 256]) // padding
        .with_extension(0x9999, vec![1, 2, 3, 4]) // desconocida
        .build_single_record();
    let info = parse_client_hello(&rec, DEFAULT_CLIENT_HELLO_MAX_BYTES).unwrap();
    assert_eq!(info.sni, "permitido.example");
}

proptest! {
    #[test]
    fn arbitrary_bytes_never_panic(data in prop::collection::vec(any::<u8>(), 0..512), chunk_sizes in prop::collection::vec(1usize..32, 1..32)) {
        let _ = parse_client_hello(&data, DEFAULT_CLIENT_HELLO_MAX_BYTES);

        let mut reader = ClientHelloReader::new(DEFAULT_CLIENT_HELLO_MAX_BYTES);
        let mut offset = 0usize;
        let mut idx = 0usize;
        while offset < data.len() {
            let step = chunk_sizes[idx % chunk_sizes.len()];
            let end = (offset + step).min(data.len());
            if reader.feed(&data[offset..end]).is_err() {
                break;
            }
            offset = end;
            idx += 1;
        }
    }

    #[test]
    fn valid_client_hello_same_verdict_under_any_partition(
        chunk_sizes in prop::collection::vec(1usize..64, 1..64),
        record_split in 1usize..128,
    ) {
        let builder = ClientHelloBuilder::default()
            .with_sni("permitido.example")
            .with_alpn(&[b"h2", b"http/1.1"])
            .with_extension(0x0a0a, vec![0x00])
            .with_extension(0x0015, vec![0x00; 80]);
        let records = builder.build_records(record_split);
        let expected = parse_client_hello(&records, DEFAULT_CLIENT_HELLO_MAX_BYTES).unwrap();

        let mut reader = ClientHelloReader::new(DEFAULT_CLIENT_HELLO_MAX_BYTES);
        let mut offset = 0usize;
        let mut idx = 0usize;
        let mut got = None;
        while offset < records.len() {
            let step = chunk_sizes[idx % chunk_sizes.len()];
            let end = (offset + step).min(records.len());
            match reader.feed(&records[offset..end]).unwrap() {
                FeedStatus::NeedMore => {}
                FeedStatus::Complete { info, consumed } => {
                    prop_assert_eq!(consumed, records.len());
                    got = Some(info);
                    break;
                }
            }
            offset = end;
            idx += 1;
        }
        prop_assert_eq!(got, Some(expected));
    }
}
