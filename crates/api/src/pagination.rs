//! Cursores de paginación. Para el cliente son opacos; adentro son la clave de orden del último
//! elemento: `<micros>_<uuid>` para issues, runs y ledger, `<seq>` para events.

use ak_store::reports::Keyset;
use chrono::DateTime;
use uuid::Uuid;

use crate::dto::PageParams;
use crate::error::ApiError;

pub const DEFAULT_LIMIT: u32 = 50;
pub const MAX_LIMIT: u32 = 200;

pub fn limit(params: &PageParams) -> Result<i64, ApiError> {
    match params.limit.unwrap_or(DEFAULT_LIMIT) {
        n @ 1..=MAX_LIMIT => Ok(i64::from(n)),
        _ => Err(ApiError::BadRequest(format!(
            "limit debe estar entre 1 y {MAX_LIMIT}"
        ))),
    }
}

pub fn encode_keyset(key: Keyset) -> String {
    format!("{}_{}", key.at.timestamp_micros(), key.id)
}

pub fn decode_keyset(params: &PageParams) -> Result<Option<Keyset>, ApiError> {
    params
        .cursor
        .as_deref()
        .map(|raw| {
            let (micros, id) = raw.split_once('_').ok_or_else(invalid)?;
            let at = micros
                .parse::<i64>()
                .ok()
                .and_then(DateTime::from_timestamp_micros)
                .ok_or_else(invalid)?;
            let id = id.parse::<Uuid>().map_err(|_| invalid())?;
            Ok(Keyset { at, id })
        })
        .transpose()
}

pub fn decode_seq(params: &PageParams) -> Result<Option<i64>, ApiError> {
    params
        .cursor
        .as_deref()
        .map(|raw| {
            raw.parse::<i64>()
                .ok()
                .filter(|s| *s >= 0)
                .ok_or_else(invalid)
        })
        .transpose()
}

fn invalid() -> ApiError {
    ApiError::BadRequest("cursor inválido".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(cursor: Option<&str>, limit: Option<u32>) -> PageParams {
        PageParams {
            limit,
            cursor: cursor.map(str::to_owned),
        }
    }

    #[test]
    fn keyset_roundtrips() {
        let key = Keyset {
            at: DateTime::from_timestamp_micros(1_790_000_000_123_456).unwrap(),
            id: Uuid::from_u128(42),
        };
        let encoded = encode_keyset(key);
        assert_eq!(
            decode_keyset(&params(Some(&encoded), None)).unwrap(),
            Some(key)
        );
        assert_eq!(decode_keyset(&params(None, None)).unwrap(), None);
    }

    #[test]
    fn bad_cursors_and_limits_are_rejected() {
        for bad in [
            "",
            "x",
            "1_no-uuid",
            "abc_00000000-0000-0000-0000-000000000000",
        ] {
            assert!(decode_keyset(&params(Some(bad), None)).is_err(), "{bad}");
        }
        assert!(decode_seq(&params(Some("-1"), None)).is_err());
        assert_eq!(decode_seq(&params(Some("7"), None)).unwrap(), Some(7));
        assert!(limit(&params(None, Some(0))).is_err());
        assert!(limit(&params(None, Some(MAX_LIMIT + 1))).is_err());
        assert_eq!(
            limit(&params(None, None)).unwrap(),
            i64::from(DEFAULT_LIMIT)
        );
    }
}
