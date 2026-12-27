//! Query-language version negotiation (#2618).
//!
//! The client supports ONE contiguous query-language version range. The
//! server announces its `[min, max]` range in the shared version slot of the
//! activation/key-login/reconnect grant (legacy peers send the old scalar or
//! nothing at all — `server_min_query_version` is `None`). A connection is
//! admitted only when the ranges overlap; the HIGHEST common version is
//! selected and used in every version-bearing request body. The check runs
//! during the handshake, so an incompatible peer fails with a typed error
//! before the first request is ever sent.

use crate::error::ClientError;

/// Lowest query-language version this client can speak.
pub(crate) const CLIENT_MIN_QUERY_VERSION: u8 =
    shamir_query_types::wire::CURRENT_QUERY_LANG_VERSION as u8;

/// Highest query-language version this client can speak.
pub(crate) const CLIENT_MAX_QUERY_VERSION: u8 =
    shamir_query_types::wire::CURRENT_QUERY_LANG_VERSION as u8;

/// Pick the highest query-language version both peers support.
///
/// `server_min` is the announced range minimum (`None` when the server sent
/// the legacy scalar or announced nothing); `server_max` is the announced (or
/// legacy scalar) maximum. Fails with
/// [`ClientError::QueryVersionIncompatible`] — surfacing both ranges — when
/// the server did not announce a range or when the ranges do not overlap.
pub(crate) fn negotiate_query_version(
    server_min: Option<u8>,
    server_max: Option<u8>,
) -> Result<u8, ClientError> {
    let (Some(server_min), Some(server_max)) = (server_min, server_max) else {
        return Err(ClientError::QueryVersionIncompatible {
            client_min: CLIENT_MIN_QUERY_VERSION,
            client_max: CLIENT_MAX_QUERY_VERSION,
            server_min,
            server_max,
        });
    };
    let common_min = server_min.max(CLIENT_MIN_QUERY_VERSION);
    let common_max = server_max.min(CLIENT_MAX_QUERY_VERSION);
    if common_min > common_max {
        return Err(ClientError::QueryVersionIncompatible {
            client_min: CLIENT_MIN_QUERY_VERSION,
            client_max: CLIENT_MAX_QUERY_VERSION,
            server_min: Some(server_min),
            server_max: Some(server_max),
        });
    }
    // Highest common version, never above what this client can speak.
    Ok(common_max)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err(
        server_min: Option<u8>,
        server_max: Option<u8>,
    ) -> ClientError {
        negotiate_query_version(server_min, server_max).unwrap_err()
    }

    /// Generic overlap: any server range containing the client's supported
    /// version selects it; the helper clamps both sides, so a client that
    /// later widens its range keeps picking the highest common version.
    #[test]
    fn highest_common_version_of_generic_overlap() {
        // Exact single-version overlap.
        assert_eq!(negotiate_query_version(Some(5), Some(5)).unwrap(), 5);
        // Server straddles the client range: clamped to the client max.
        assert_eq!(negotiate_query_version(Some(2), Some(7)).unwrap(), 5);
        // Server floor at the client floor, higher ceiling.
        assert_eq!(negotiate_query_version(Some(5), Some(9)).unwrap(), 5);
        // Server ceiling at the client max, lower floor.
        assert_eq!(negotiate_query_version(Some(2), Some(5)).unwrap(), 5);
    }

    #[test]
    fn disjoint_ranges_are_typed_errors_with_both_sides() {
        assert!(matches!(
            err(Some(2), Some(4)),
            ClientError::QueryVersionIncompatible {
                client_min: 5,
                client_max: 5,
                server_min: Some(2),
                server_max: Some(4),
            }
        ));
    }

    #[test]
    fn unannounced_range_is_a_typed_error() {
        for (min, max) in [(None, None), (None, Some(5)), (Some(5), None)] {
            assert!(matches!(
                negotiate_query_version(min, max),
                Err(ClientError::QueryVersionIncompatible { .. })
            ));
        }
    }
}
