use std::time::{SystemTime, UNIX_EPOCH};

use bytes::{Buf, BufMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{ProxyError, Result};
use crate::protocol::constants::PROTO_TAG_INTERMEDIATE;

const REQ_PQ_MULTI: u32 = 0xbe7e_8ef1;
const RES_PQ: u32 = 0x0516_2463;
const VECTOR_LONG: u32 = 0x1cb5_c415;

const PLAIN_HEADER_LEN: usize = 20;
const REQUEST_BODY_LEN: usize = 4 + 16;
const REQUEST_PAYLOAD_LEN: usize = PLAIN_HEADER_LEN + REQUEST_BODY_LEN;
// Constructor, two nonces, TL bytes, vector header, and one fingerprint.
const MIN_BODY_LEN: usize = 4 + 16 + 16 + 4 + 8 + 8;
const MAX_BODY_LEN: usize = 512;
const MAX_PADDING_LEN: usize = 1024;
const MIN_RESPONSE_LEN: usize = PLAIN_HEADER_LEN + MIN_BODY_LEN;
const MAX_RESPONSE_LEN: usize = PLAIN_HEADER_LEN + MAX_BODY_LEN + MAX_PADDING_LEN;

/// Exchange one plaintext MTProto request on a dedicated stream under the caller's deadline.
pub(super) async fn probe<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) -> Result<()> {
    let message_id = client_message_id(SystemTime::now())
        .ok_or_else(|| ProxyError::Internal("wall clock out of range for Telegram probe".into()))?;
    let nonce: [u8; 16] = rand::random();

    let mut request = [0u8; PROTO_TAG_INTERMEDIATE.len() + 4 + REQUEST_PAYLOAD_LEN];
    let mut encoded = &mut request[..];
    encoded.put_slice(&PROTO_TAG_INTERMEDIATE);
    encoded.put_u32_le(REQUEST_PAYLOAD_LEN as u32);
    encoded.put_u64_le(0);
    encoded.put_u64_le(message_id);
    encoded.put_u32_le(REQUEST_BODY_LEN as u32);
    encoded.put_u32_le(REQ_PQ_MULTI);
    encoded.put_slice(&nonce);
    stream.write_all(&request).await?;
    stream.flush().await?;

    let mut prefix = [0u8; 4];
    stream.read_exact(&mut prefix).await?;
    let len = u32::from_le_bytes(prefix) as usize;
    if !(MIN_RESPONSE_LEN..=MAX_RESPONSE_LEN).contains(&len) || !len.is_multiple_of(4) {
        return Err(ProxyError::InvalidMessageLength {
            len,
            min: MIN_RESPONSE_LEN,
            max: MAX_RESPONSE_LEN,
        });
    }

    let mut response = [0u8; MAX_RESPONSE_LEN];
    stream.read_exact(&mut response[..len]).await?;
    parse_response(&response[..len], &nonce)
        .ok_or_else(|| ProxyError::InvalidHandshake("malformed Telegram probe response".into()))
}

fn client_message_id(now: SystemTime) -> Option<u64> {
    let elapsed = now.duration_since(UNIX_EPOCH).ok()?;
    let seconds = u32::try_from(elapsed.as_secs()).ok()?;
    let fractional = (u64::from(elapsed.subsec_nanos()) << 32) / 1_000_000_000;
    // Client IDs are divisible by four and must have a nonzero fractional part.
    Some((u64::from(seconds) << 32) | (fractional & !3).max(4))
}

fn parse_response(mut frame: &[u8], nonce: &[u8; 16]) -> Option<()> {
    let auth_key_id = frame.try_get_u64_le().ok()?;
    let message_id = frame.try_get_u64_le().ok()?;
    let body_len = frame.try_get_u32_le().ok()? as usize;
    if auth_key_id != 0
        || message_id & 1 == 0
        || !(MIN_BODY_LEN..=MAX_BODY_LEN).contains(&body_len)
        || !body_len.is_multiple_of(4)
    {
        return None;
    }

    // Tolerate bounded trailing padding for compatibility. Parse TL fields within the body.
    let (mut body, padding) = frame.split_at_checked(body_len)?;
    if padding.len() > MAX_PADDING_LEN || body.try_get_u32_le().ok()? != RES_PQ {
        return None;
    }

    let (echoed_nonce, rest) = body.split_first_chunk::<16>()?;
    if echoed_nonce != nonce {
        return None;
    }
    let (_server_nonce, rest) = rest.split_first_chunk::<16>()?;
    let mut fingerprints = skip_pq(rest)?;
    if fingerprints.try_get_u32_le().ok()? != VECTOR_LONG {
        return None;
    }
    let count = fingerprints.try_get_u32_le().ok()? as usize;
    if count == 0 || count.checked_mul(8)? != fingerprints.len() {
        return None;
    }
    Some(())
}

fn skip_pq(field: &[u8]) -> Option<&[u8]> {
    let len = usize::from(*field.first()?);
    if !(1..=8).contains(&len) {
        return None;
    }
    let end = 1 + len;
    let (encoded, rest) = field.split_at_checked(end.next_multiple_of(4))?;
    if encoded[end..].iter().any(|&byte| byte != 0) {
        return None;
    }
    Some(rest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;
    use std::time::Duration;
    use tokio::io::duplex;
    use tokio::time::timeout;

    const TEST_TIMEOUT: Duration = Duration::from_secs(1);

    async fn exchange(capacity: usize, reply: impl FnOnce(&[u8; 48]) -> Vec<u8>) -> Result<()> {
        let (mut client, mut peer) = duplex(capacity);
        let server = async move {
            let mut request = [0u8; 48];
            peer.read_exact(&mut request).await.unwrap();
            peer.write_all(&reply(&request)).await.unwrap();
        };
        let (result, ()) = timeout(TEST_TIMEOUT, async {
            tokio::join!(probe(&mut client), server)
        })
        .await
        .unwrap();
        result
    }

    fn response(request: &[u8; 48]) -> Vec<u8> {
        let mut response = vec![0; 24];
        response[..4].copy_from_slice(&100u32.to_le_bytes());
        response[12] = 1; // Server message ID.
        response[20..24].copy_from_slice(&80u32.to_le_bytes());
        response.extend_from_slice(&[0x63, 0x24, 0x16, 0x05]);
        response.extend_from_slice(&request[32..48]);
        response.extend_from_slice(&[0x34; 16]); // Server nonce.
        response.extend_from_slice(&[8, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0]); // TL bytes.
        response.extend_from_slice(&[0x15, 0xc4, 0xb5, 0x1c, 3, 0, 0, 0]);
        response.extend_from_slice(&[0xab; 24]); // Three fingerprints.
        response
    }

    fn set_frame_len(response: &mut [u8]) {
        let len = (response.len() - 4) as u32;
        response[..4].copy_from_slice(&len.to_le_bytes());
    }

    #[test]
    fn message_id_uses_fixed_point_unix_time() {
        let now = UNIX_EPOCH + Duration::new(0x1234_5678, 750_000_001);
        assert_eq!(client_message_id(now), Some(0x1234_5678_c000_0004));
        assert_eq!(client_message_id(UNIX_EPOCH), Some(4));
        assert_eq!(client_message_id(UNIX_EPOCH - Duration::from_secs(1)), None);
    }

    #[tokio::test(start_paused = true)]
    async fn writes_intermediate_request_and_accepts_fragmented_response() {
        // A three-byte pipe fragments even the four-byte intermediate prefix.
        exchange(3, |request| {
            assert_eq!(&request[..8], &[0xee, 0xee, 0xee, 0xee, 40, 0, 0, 0]);
            assert_eq!(&request[8..16], &[0; 8]);
            let message_id = u64::from_le_bytes(request[16..24].try_into().unwrap());
            assert_eq!(message_id & 3, 0);
            assert_ne!(message_id as u32, 0);
            assert_eq!(&request[24..32], &[20, 0, 0, 0, 0xf1, 0x8e, 0x7e, 0xbe]);
            response(request)
        })
        .await
        .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn rejects_bad_transport_prefix_without_waiting_for_body() {
        for len in [0u32, 72, 101, 1560, u32::MAX] {
            let (mut client, mut peer) = duplex(64);
            let result = timeout(TEST_TIMEOUT, async {
                peer.write_all(&len.to_le_bytes()).await.unwrap();
                probe(&mut client).await
            })
            .await
            .unwrap();
            assert!(matches!(
                result,
                Err(ProxyError::InvalidMessageLength { .. })
            ));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn rejects_malformed_envelope_and_tl_fields() {
        for (field, offset, byte) in [
            ("auth key ID", 4, 1),
            ("server message ID", 12, 2),
            ("unaligned body length", 20, 79),
            ("body length larger than frame", 20, 84),
            ("fingerprint drawn from padding", 20, 72),
            ("resPQ constructor", 24, 0),
            ("empty pq", 60, 0),
            ("oversized pq with unchanged alignment", 60, 9),
            ("reserved TL bytes length", 60, 255),
            ("long TL bytes marker", 60, 254),
            ("nonzero TL alignment padding", 69, 1),
            ("vector constructor", 72, 0),
            ("too few fingerprints", 76, 4),
            ("too many fingerprints", 76, 2),
        ] {
            let result = exchange(128, |request| {
                let mut response = response(request);
                response[offset] = byte;
                response
            })
            .await;
            assert!(
                matches!(result, Err(ProxyError::InvalidHandshake(_))),
                "{field}"
            );
        }

        let result = exchange(128, |request| {
            let mut response = response(request);
            response[20] = 56;
            response[76] = 0;
            response.truncate(80);
            set_frame_len(&mut response);
            response
        })
        .await;
        assert!(matches!(result, Err(ProxyError::InvalidHandshake(_))));
    }

    #[tokio::test(start_paused = true)]
    async fn checks_nonce_and_trailing_padding_bound() {
        let wrong_nonce = exchange(128, |request| {
            let mut response = response(request);
            response[28] ^= 1;
            response
        })
        .await;
        assert!(matches!(wrong_nonce, Err(ProxyError::InvalidHandshake(_))));

        for padding_len in [1024, 1028] {
            let result = exchange(2048, |request| {
                let mut response = response(request);
                response.resize(response.len() + padding_len, 0x81);
                set_frame_len(&mut response);
                response
            })
            .await;
            if padding_len == 1024 {
                result.unwrap();
            } else {
                assert!(matches!(result, Err(ProxyError::InvalidHandshake(_))));
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn checks_body_bound_with_many_fingerprints() {
        for count in [57u32, 58] {
            let result = exchange(1024, |request| {
                let mut response = response(request);
                response[76..80].copy_from_slice(&count.to_le_bytes());
                response.resize(80 + count as usize * 8, 0xab);
                let body_len = (response.len() - 24) as u32;
                response[20..24].copy_from_slice(&body_len.to_le_bytes());
                set_frame_len(&mut response);
                response
            })
            .await;
            if count == 57 {
                result.unwrap();
            } else {
                assert!(matches!(result, Err(ProxyError::InvalidHandshake(_))));
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn reports_truncated_prefix_and_body_as_io_errors() {
        for len in [2, 71] {
            let result = exchange(128, |request| {
                let mut response = response(request);
                response.truncate(len);
                response
            })
            .await;
            assert!(matches!(
                result,
                Err(ProxyError::Io(error)) if error.kind() == ErrorKind::UnexpectedEof
            ));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn caller_deadline_bounds_a_silent_peer() {
        let (mut client, _peer) = duplex(64);
        assert!(timeout(TEST_TIMEOUT, probe(&mut client)).await.is_err());
    }
}
