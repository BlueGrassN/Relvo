//! Bounded first-packet policy checks for TCP streams and UDP datagrams.

mod sni;
pub use sni::SniPolicy;

use std::{borrow::Cow, io, time::Duration};

use tokio::io::AsyncRead;

use crate::prefixed_io::{Cursor, PrefixedStream, http_field, http_line, trim_http_ows};

/// Zero-decryption TLS SNI / HTTP / `BitTorrent` peek with sleep-bypass defense.
#[derive(Debug, Default)]
pub struct PeekModule;

const MAX_PEEK_BYTES: usize = 16 * 1024;
pub(crate) const ADMISSION_BYTES: usize = 2 * 1024;
pub(crate) const TLS_HELLO_TIMEOUT: Duration = Duration::from_secs(3);
const BT: &[u8] = b"\x13BitTorrent protocol";
const HTTP_METHODS: &[&[u8]] = &[
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"HEAD ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
    b"PROPFIND ",
    b"PROPPATCH ",
    b"MKCOL ",
    b"COPY ",
    b"MOVE ",
    b"LOCK ",
    b"UNLOCK ",
    b"PRI * HTTP/2.0\r\n\r\n",
];
const ALLOW: PeekDecision = PeekDecision::Allow { sni: None };

#[derive(Debug, Clone, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "The public policy fields are frozen"
)]
pub struct PeekPolicy {
    pub block_bt: bool,
    pub block_plain_http: bool,
    pub allow_http_websocket: bool,
    pub require_tls: bool,
    pub reject_empty_sni: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeekDecision {
    Allow { sni: Option<String> },
    NeedMoreBytes,
    Block(BlockReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockReason {
    BitTorrent,
    PlainHttp,
    NonTlsTraffic,
    EmptySni,
    PeekTimeout,
}

/// Classifies up to 16 KiB, parsing TLS when the policy requires TLS or checks SNI.
#[must_use]
pub fn inspect_tcp_first_packet(buf: &[u8], policy: &PeekPolicy) -> PeekDecision {
    inspect_tcp(buf, policy, false)
}

fn inspect_tcp(buf: &[u8], policy: &PeekPolicy, need_sni: bool) -> PeekDecision {
    let buf = buf.get(..MAX_PEEK_BYTES).unwrap_or(buf);
    if buf.is_empty() {
        return PeekDecision::NeedMoreBytes;
    }
    if policy.block_bt {
        if buf.starts_with(BT) {
            return PeekDecision::Block(BlockReason::BitTorrent);
        }
        if BT.starts_with(buf) {
            return PeekDecision::NeedMoreBytes;
        }
    }
    if policy.block_plain_http {
        if HTTP_METHODS.iter().any(|method| buf.starts_with(method)) {
            return inspect_http(buf, policy);
        }
        if HTTP_METHODS.iter().any(|method| method.starts_with(buf)) {
            return PeekDecision::NeedMoreBytes;
        }
    }
    // The effective need combines the caller's routing need with policy
    // enforcement; without it the first chunk releases without TLS parsing.
    let need_sni_effective = need_sni || policy.require_tls || policy.reject_empty_sni;
    if !need_sni_effective {
        return ALLOW;
    }
    match buf {
        [0x16] | [0x16, 0x03] => return PeekDecision::NeedMoreBytes,
        [0x16, 0x03, 0x00..=0x04, ..] => (),
        _ => return non_tls(policy),
    }
    match inspect_client_hello(buf, true) {
        Ok(None) if policy.reject_empty_sni => PeekDecision::Block(BlockReason::EmptySni),
        Ok(sni) => PeekDecision::Allow { sni },
        Err(HelloError::Incomplete) if buf.len() < MAX_PEEK_BYTES => PeekDecision::NeedMoreBytes,
        Err(HelloError::Incomplete) if !policy.require_tls && !policy.reject_empty_sni => ALLOW,
        Err(HelloError::Incomplete) => PeekDecision::Block(BlockReason::PeekTimeout),
        Err(HelloError::Malformed) if policy.reject_empty_sni => {
            PeekDecision::Block(BlockReason::NonTlsTraffic)
        }
        Err(HelloError::Malformed) => non_tls(policy),
    }
}

/// Checks the best-effort `BitTorrent` DHT signatures on a complete UDP datagram.
#[must_use]
pub fn inspect_udp_first_packet(buf: &[u8], policy: &PeekPolicy) -> PeekDecision {
    if policy.block_bt && (is_dht_bencode(buf) || is_utp_packet(buf)) {
        return PeekDecision::Block(BlockReason::BitTorrent);
    }
    ALLOW
}

// Lightweight BEP 5/BEP 15/BEP 44 detection over top-level dictionary keys:
// the whole datagram must walk as one bencode value. Compliant queries sort
// `1:a` before `1:q`, so `d1:q...` prefix rules can never match them. BEP 15
// tracker-style packets additionally carry top-level `action`/`transaction`.
fn is_dht_bencode(buf: &[u8]) -> bool {
    if buf.first() != Some(&b'd') {
        return false;
    }
    let mut pos = 1usize;
    let (mut has_q, mut has_a, mut has_r, mut has_e, mut has_ad) =
        (false, false, false, false, false);
    let (mut has_action, mut has_transaction) = (false, false);
    let (mut a_is_dict, mut r_is_dict, mut e_is_list) = (false, false, false);
    let (mut a_has_seq, mut r_has_id) = (false, false);
    let (mut q_value, mut y_value): (Option<&[u8]>, Option<&[u8]>) = (None, None);
    loop {
        if buf.get(pos) == Some(&b'e') {
            pos += 1;
            break;
        }
        let Some((key, after_key)) = bencode_string(buf, pos) else {
            return false;
        };
        pos = after_key;
        let Some(&value_kind) = buf.get(pos) else {
            return false;
        };
        if key == b"q" {
            has_q = true;
        } else if key == b"a" {
            has_a = true;
        } else if key == b"r" {
            has_r = true;
        } else if key == b"e" {
            has_e = true;
        } else if key == b"ad" {
            has_ad = true;
        } else if key == b"action" {
            has_action = true;
        } else if key == b"transaction" {
            has_transaction = true;
        }
        if value_kind.is_ascii_digit() && key == b"q" {
            q_value = bencode_string(buf, pos).map(|(value, _)| value);
        } else if value_kind.is_ascii_digit() && key == b"y" {
            y_value = bencode_string(buf, pos).map(|(value, _)| value);
        }
        if key == b"e" {
            e_is_list = value_kind == b'l';
        }
        let value_end = if (key == b"a" || key == b"r") && value_kind == b'd' {
            if key == b"a" {
                a_is_dict = true;
            } else {
                r_is_dict = true;
            }
            let mut sub = pos + 1;
            loop {
                if buf.get(sub) == Some(&b'e') {
                    sub += 1;
                    break;
                }
                let Some((subkey, after_subkey)) = bencode_string(buf, sub) else {
                    return false;
                };
                if key == b"a" {
                    a_has_seq |= subkey == b"seq";
                } else {
                    r_has_id |= subkey == b"id";
                }
                let Some(end) = bencode_skip(buf, after_subkey, 2) else {
                    return false;
                };
                sub = end;
            }
            sub
        } else {
            let Some(end) = bencode_skip(buf, pos, 1) else {
                return false;
            };
            end
        };
        pos = value_end;
    }
    if pos != buf.len() {
        return false;
    }
    let (known_q, y_dht) = dht_known_query(q_value, y_value);
    a_is_dict && has_q
        || r_is_dict && r_has_id
        || e_is_list
        || known_q
        || a_is_dict && a_has_seq
        || has_ad && (has_q || has_a || has_e || has_r)
        || y_dht && (has_a || has_q || has_r || has_e)
        || a_is_dict && has_action
        || has_a && has_action && has_transaction
}

fn dht_known_query(q_value: Option<&[u8]>, y_value: Option<&[u8]>) -> (bool, bool) {
    let known_q = q_value.is_some_and(|value| {
        [
            b"ping".as_slice(),
            b"find_node".as_slice(),
            b"get_peers".as_slice(),
            b"announce_peer".as_slice(),
            b"put".as_slice(),
            b"get".as_slice(),
        ]
        .contains(&value)
    });
    let y_dht = y_value
        .is_some_and(|value| [b"q".as_slice(), b"r".as_slice(), b"e".as_slice()].contains(&value));
    (known_q, y_dht)
}

// Bounded BEP 29 uTP heuristic over the fixed 20-byte header: version/type
// nibbles must be legal (type 0..=4 = DATA/FIN/STATE/SYN/RST), the extension
// byte must be a defined value (0 = none, 1 = selective ACK), and at least
// one of the timestamp (bytes 4..8) / sequence (bytes 16..18) fields must be
// non-zero. The extension check keeps random/DNS-like binary (`0x12'34'...`)
// from passing on the nibbles alone: false positives drop from roughly 2%
// (nibble check only) to well under 0.1% of random payloads, at the accepted
// cost of missing uTP packets with an all-zero timestamp *and* sequence.
const UTP_MIN_LEN: usize = 20;

fn is_utp_packet(buf: &[u8]) -> bool {
    if buf.len() < UTP_MIN_LEN {
        return false;
    }
    let (Some(&first), Some(&extension)) = (buf.first(), buf.get(1)) else {
        return false;
    };
    if first >> 4 != 1 || !(0..=4).contains(&(first & 0x0f)) || extension > 1 {
        return false;
    }
    let nonzero = |range: std::ops::Range<usize>| {
        buf.get(range)
            .is_some_and(|field| field.iter().any(|&byte| byte != 0))
    };
    nonzero(4..8) || nonzero(16..18)
}

fn bencode_string(buf: &[u8], pos: usize) -> Option<(&[u8], usize)> {
    let mut len: usize = 0;
    let mut cursor = pos;
    while let Some(&byte) = buf.get(cursor) {
        if !byte.is_ascii_digit() {
            break;
        }
        len = len.checked_mul(10)?.checked_add(usize::from(byte - b'0'))?;
        cursor += 1;
    }
    if cursor == pos || buf.get(cursor) != Some(&b':') {
        return None;
    }
    let start = cursor + 1;
    let end = start.checked_add(len)?;
    buf.get(start..end).map(|value| (value, end))
}

fn bencode_skip(buf: &[u8], pos: usize, depth: usize) -> Option<usize> {
    const MAX_DEPTH: usize = 32;
    if depth > MAX_DEPTH {
        return None;
    }
    match *buf.get(pos)? {
        b'i' => {
            let end = buf.get(pos + 1..)?.iter().position(|&byte| byte == b'e')? + pos + 1;
            let digits = buf.get(pos + 1..end)?;
            let valid = match digits {
                [] => false,
                [b'-', rest @ ..] => !rest.is_empty() && rest.iter().all(u8::is_ascii_digit),
                rest => rest.iter().all(u8::is_ascii_digit),
            };
            valid.then_some(end + 1)
        }
        b'l' => {
            let mut cursor = pos + 1;
            loop {
                if buf.get(cursor) == Some(&b'e') {
                    return Some(cursor + 1);
                }
                cursor = bencode_skip(buf, cursor, depth + 1)?;
            }
        }
        b'd' => {
            let mut cursor = pos + 1;
            loop {
                if buf.get(cursor) == Some(&b'e') {
                    return Some(cursor + 1);
                }
                let (_, after_key) = bencode_string(buf, cursor)?;
                cursor = bencode_skip(buf, after_key, depth + 1)?;
            }
        }
        byte if byte.is_ascii_digit() => bencode_string(buf, pos).map(|(_, end)| end),
        _ => None,
    }
}

/// Waits before dialing for TLS policy or SNI routing, with a deadline capped at three seconds.
/// The caller decides how to route an allowed connection without SNI.
pub async fn peek_pre_dial_tls<S: AsyncRead + Unpin>(
    stream: S,
    policy: &PeekPolicy,
    need_sni: bool,
    timeout: Duration,
) -> io::Result<(PeekDecision, PrefixedStream<S>)> {
    inspect_stream(
        stream,
        policy,
        need_sni,
        Some(timeout.min(TLS_HELLO_TIMEOUT)),
    )
    .await
}

/// Inspects the client's first bytes while the caller forwards server greetings independently.
/// The caller owns the connection idle deadline.
pub async fn inspect_first_non_empty_client_chunk<S: AsyncRead + Unpin>(
    stream: S,
    policy: &PeekPolicy,
) -> io::Result<(PeekDecision, PrefixedStream<S>)> {
    inspect_stream(stream, policy, false, None).await
}

async fn inspect_stream<S: AsyncRead + Unpin>(
    stream: S,
    policy: &PeekPolicy,
    need_sni: bool,
    timeout: Option<Duration>,
) -> io::Result<(PeekDecision, PrefixedStream<S>)> {
    // SNI is only needed when the caller asks for routing or the policy
    // enforces TLS / a non-empty SNI; otherwise do not force a hello wait.
    let need_sni_effective = need_sni || policy.require_tls || policy.reject_empty_sni;
    let (decision, stream) = PrefixedStream::inspect_prefix(
        stream,
        if timeout.is_some() {
            ADMISSION_BYTES
        } else {
            MAX_PEEK_BYTES
        },
        timeout,
        |buf| {
            if timeout.is_some()
                && (policy.require_tls || policy.reject_empty_sni)
                && let [0x16, 3, _, high, low, ..] = buf
                && usize::from(u16::from_be_bytes([*high, *low])) + 5 > ADMISSION_BYTES
            {
                return Some(PeekDecision::Block(BlockReason::PeekTimeout));
            }
            match inspect_tcp(buf, policy, need_sni_effective) {
                PeekDecision::NeedMoreBytes => None,
                decision => Some(decision),
            }
        },
    )
    .await?;
    let decision = decision.unwrap_or_else(|| {
        if timeout.is_none() && stream.prefix_eof() && !stream.prefix_is_empty() {
            eof_prefix_decision(stream.prefix_slice(), policy)
        } else if timeout.is_none() && stream.prefix_is_empty() && !policy.require_tls {
            ALLOW // An orderly client half-close leaves the server direction usable.
        } else if !policy.require_tls && !policy.reject_empty_sni {
            // Optional-SNI peek (routing only): reaching the cap, deadline,
            // or EOF without a complete SNI downgrades to Allow. Definite
            // BT/HTTP signature prefixes at EOF still block via the EOF
            // classifier; every other outcome is allowed without SNI.
            if stream.prefix_eof() && !stream.prefix_is_empty() {
                eof_prefix_decision(stream.prefix_slice(), policy)
            } else {
                ALLOW
            }
        } else {
            PeekDecision::Block(BlockReason::PeekTimeout)
        }
    });
    Ok((decision, stream))
}

// On a clean EOF no further bytes can disambiguate a true signature prefix, so
// classify the buffered prefix itself instead of reporting a peek timeout.
fn eof_prefix_decision(buf: &[u8], policy: &PeekPolicy) -> PeekDecision {
    if policy.block_bt && BT.starts_with(buf) {
        return PeekDecision::Block(BlockReason::BitTorrent);
    }
    if policy.block_plain_http
        && HTTP_METHODS
            .iter()
            .any(|method| method.starts_with(buf) || buf.starts_with(method))
    {
        return PeekDecision::Block(BlockReason::PlainHttp);
    }
    if policy.reject_empty_sni
        && matches!(buf, [0x16] | [0x16, 0x03] | [0x16, 0x03, 0x00..=0x04, ..])
    {
        return PeekDecision::Block(BlockReason::EmptySni);
    }
    if policy.require_tls {
        return PeekDecision::Block(BlockReason::NonTlsTraffic);
    }
    ALLOW
}

fn non_tls(policy: &PeekPolicy) -> PeekDecision {
    if policy.require_tls {
        PeekDecision::Block(BlockReason::NonTlsTraffic)
    } else {
        ALLOW
    }
}

fn inspect_http(buf: &[u8], policy: &PeekPolicy) -> PeekDecision {
    if !policy.allow_http_websocket {
        return PeekDecision::Block(BlockReason::PlainHttp);
    }
    match buf.windows(4).position(|window| window == b"\r\n\r\n") {
        Some(end) if buf.get(..end + 2).is_some_and(websocket_headers) => non_tls(policy),
        None if buf.len() < MAX_PEEK_BYTES => PeekDecision::NeedMoreBytes,
        _ => PeekDecision::Block(BlockReason::PlainHttp),
    }
}

fn websocket_headers(head: &[u8]) -> bool {
    let mut lines = head.split_inclusive(|&byte| byte == b'\n');
    let Some(request_line) = lines.next().and_then(http_line) else {
        return false;
    };
    // RFC 6455 handshake request line: `GET <target> HTTP/1.1` exactly.
    if !request_line.starts_with(b"GET ") || !request_line.ends_with(b" HTTP/1.1") {
        return false;
    }
    let Some(target_end) = request_line.len().checked_sub(9) else {
        return false;
    };
    let Some(target) = request_line.get(4..target_end) else {
        return false;
    };
    if target.is_empty() || target.iter().any(|&byte| byte == b' ' || byte == b'\t') {
        return false;
    }
    let (mut upgrade, mut connection, mut key, mut version, mut host) =
        (false, false, false, false, false);
    let has_token = |value: &[u8], token: &[u8]| {
        value
            .split(|&byte| byte == b',')
            .map(trim_http_ows)
            .any(|item| item.eq_ignore_ascii_case(token))
    };
    for line in lines {
        let Some((name, value)) = http_field(line) else {
            return false;
        };
        let value = trim_http_ows(value);
        if name.eq_ignore_ascii_case(b"upgrade") {
            upgrade |= has_token(value, b"websocket");
        } else if name.eq_ignore_ascii_case(b"connection") {
            connection |= has_token(value, b"upgrade");
        } else if name.eq_ignore_ascii_case(b"host") {
            host |= !value.is_empty();
        } else if name.eq_ignore_ascii_case(b"sec-websocket-key") {
            key |= websocket_key_is_valid(value);
        } else if name.eq_ignore_ascii_case(b"sec-websocket-version") {
            version |= value == b"13";
        }
    }
    upgrade && connection && key && version && host
}

// RFC 6455: `Sec-WebSocket-Key` is the base64 encoding of a 16-byte nonce.
// Hand-rolled strict decoding (no dependency): canonical alphabet, padding
// only as a 0-2 byte '=' suffix, and a decoded length of exactly 16 bytes.
const WEBSOCKET_KEY_DECODED_LEN: usize = 16;

fn base64_value(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn websocket_key_is_valid(value: &[u8]) -> bool {
    if value.is_empty() || !value.len().is_multiple_of(4) {
        return false;
    }
    let padding = value.iter().rev().take_while(|&&byte| byte == b'=').count();
    if padding > 2 {
        return false;
    }
    let Some(body_end) = value.len().checked_sub(padding) else {
        return false;
    };
    let Some(body) = value.get(..body_end) else {
        return false;
    };
    if body
        .iter()
        .any(|&byte| byte == b'=' || base64_value(byte).is_none())
    {
        return false;
    }
    // Every non-padding byte is a valid sextet and the input is a whole
    // number of quads, so the decoded length is fully determined here.
    let decoded_len = (value.len() / 4)
        .checked_mul(3)
        .and_then(|n| n.checked_sub(padding));
    decoded_len == Some(WEBSOCKET_KEY_DECODED_LEN)
}

enum HelloError {
    Incomplete,
    Malformed,
}

/// Require an unambiguous name from a complete TLS handshake prefix.
#[must_use]
pub fn inspect_complete_sni(buf: &[u8]) -> PeekDecision {
    match inspect_client_hello(buf.get(..ADMISSION_BYTES).unwrap_or(buf), false) {
        Ok(Some(host)) => PeekDecision::Allow { sni: Some(host) },
        Ok(None) => PeekDecision::Block(BlockReason::EmptySni),
        Err(HelloError::Malformed) => PeekDecision::Block(BlockReason::NonTlsTraffic),
        Err(HelloError::Incomplete) if buf.len() < ADMISSION_BYTES => PeekDecision::NeedMoreBytes,
        Err(HelloError::Incomplete) => PeekDecision::Block(BlockReason::PeekTimeout),
    }
}

/// Admission by name must inspect the entire `ClientHello`. A prefix may
/// contain a valid name before a second, conflicting extension.
pub(crate) async fn peek_complete_sni<S: AsyncRead + Unpin>(
    stream: S,
    timeout: Duration,
) -> io::Result<(PeekDecision, PrefixedStream<S>)> {
    let (decision, stream) = PrefixedStream::inspect_prefix(
        stream,
        ADMISSION_BYTES,
        Some(timeout.min(TLS_HELLO_TIMEOUT)),
        |buf| match inspect_complete_sni(buf) {
            PeekDecision::NeedMoreBytes => None,
            decision => Some(decision),
        },
    )
    .await?;
    Ok((
        decision.unwrap_or(PeekDecision::Block(BlockReason::PeekTimeout)),
        stream,
    ))
}

fn inspect_client_hello(buf: &[u8], allow_prefix: bool) -> Result<Option<String>, HelloError> {
    let mut records = Cursor(buf);
    let mut hello: Cow<'_, [u8]> = Cow::Borrowed(&[]);
    loop {
        let before = records.0.len();
        match tls_payload(&mut records) {
            Ok(fragment) => {
                if matches!(hello, Cow::Borrowed(slice) if slice.is_empty()) {
                    hello = Cow::Borrowed(fragment);
                } else {
                    hello.to_mut().extend_from_slice(fragment);
                }
            }
            Err(HelloError::Incomplete) if !allow_prefix => return Err(HelloError::Incomplete),
            Err(HelloError::Incomplete) => {
                // `tls_payload` consumed a complete 5-byte record header before
                // failing on a short payload, leaving the partial fragment in
                // `records`; a complete SNI there can be allowed immediately.
                if before.checked_sub(records.0.len()) == Some(5) {
                    let fragment = records.0;
                    if matches!(hello, Cow::Borrowed(slice) if slice.is_empty()) {
                        hello = Cow::Borrowed(fragment);
                    } else {
                        hello.to_mut().extend_from_slice(fragment);
                    }
                }
                return client_hello_prefix_result(&hello);
            }
            Err(HelloError::Malformed) => return Err(HelloError::Malformed),
        }
        let result = client_hello(&hello);
        if matches!(result, Err(HelloError::Incomplete)) {
            if records.0.is_empty() {
                return if allow_prefix {
                    client_hello_prefix_result(&hello)
                } else {
                    result
                };
            }
        } else {
            return result;
        }
    }
}

fn client_hello_prefix_result(hello: &[u8]) -> Result<Option<String>, HelloError> {
    match client_hello_sni_prefix(hello) {
        Some(sni) => Ok(Some(sni)),
        None => Err(HelloError::Incomplete),
    }
}

// Best-effort streaming scan: returns only a complete, valid, non-empty SNI
// from a handshake prefix. Any shortage or structural failure returns `None`
// so classification stays `Incomplete` until the full message is available
// (where malformed input is then reported definitively).
fn client_hello_sni_prefix(buf: &[u8]) -> Option<String> {
    if buf.first() != Some(&0x01) {
        return None;
    }
    let Some(&[high, mid, low]) = buf.get(1..4) else {
        return None;
    };
    let declared = (usize::from(high) << 16) | (usize::from(mid) << 8) | usize::from(low);
    let available = buf.get(4..)?;
    let body = available.get(..declared.min(available.len()))?;
    let mut cursor = Cursor(body);
    cursor.take(34)?;
    let session = cursor.vector8()?;
    let cipher_suites = cursor.vector16()?;
    let compression = cursor.vector8()?;
    if session.len() > 32
        || cipher_suites.is_empty()
        || !cipher_suites.len().is_multiple_of(2)
        || compression.is_empty()
        || cursor.0.is_empty()
    {
        return None;
    }
    cursor.u16()?;
    while !cursor.0.is_empty() {
        let kind = cursor.u16()?;
        let data = cursor.vector16()?;
        if kind == 0 {
            let name = server_name(data)?;
            return (!name.is_empty()).then(|| name.to_owned());
        }
    }
    None
}

fn client_hello(buf: &[u8]) -> Result<Option<String>, HelloError> {
    if !buf.starts_with(&[0x01]) {
        return Err(HelloError::Malformed);
    }
    let Some(&[high, mid, low]) = buf.get(1..4) else {
        return Err(HelloError::Incomplete);
    };
    let len = (usize::from(high) << 16) | (usize::from(mid) << 8) | usize::from(low);
    let body = buf.get(4..4 + len).ok_or(HelloError::Incomplete)?;
    let sni = client_hello_sni(body).ok_or(HelloError::Malformed)?;
    Ok((!sni.is_empty()).then(|| sni.to_owned()))
}

fn client_hello_sni(body: &[u8]) -> Option<&str> {
    let mut body = Cursor(body);
    body.take(34)?; // Legacy version and random.
    let session = body.vector8()?;
    let cipher_suites = body.vector16()?;
    let compression = body.vector8()?;
    if session.len() > 32
        || cipher_suites.is_empty()
        || !cipher_suites.len().is_multiple_of(2)
        || compression.is_empty()
    {
        return None;
    }
    if body.0.is_empty() {
        return Some("");
    }
    let mut extensions = Cursor(body.vector16()?);
    if !body.0.is_empty() {
        return None;
    }
    let mut sni = None;
    while !extensions.0.is_empty() {
        let kind = extensions.u16()?;
        let data = extensions.vector16()?;
        if kind == 0 && sni.replace(server_name(data)?).is_some() {
            return None;
        }
    }
    Some(sni.unwrap_or_default())
}

fn server_name(data: &[u8]) -> Option<&str> {
    let mut extension = Cursor(data);
    let mut list = Cursor(extension.vector16()?);
    if !extension.0.is_empty() {
        return None;
    }
    if list.0.is_empty() {
        return Some("");
    }
    if list.take(1)? != [0] {
        return None;
    }
    let name = list.vector16()?;
    if list.0.is_empty() && name.iter().all(u8::is_ascii_graphic) {
        std::str::from_utf8(name).ok()
    } else {
        None
    }
}

fn tls_payload<'a>(record: &mut Cursor<'a>) -> Result<&'a [u8], HelloError> {
    let header = record.take(3).ok_or(HelloError::Incomplete)?;
    if !matches!(header, [0x16, 0x03, 0x00..=0x04]) {
        return Err(HelloError::Malformed);
    }
    let len = usize::from(record.u16().ok_or(HelloError::Incomplete)?);
    if !(1..=16 * 1024).contains(&len) {
        return Err(HelloError::Malformed);
    }
    record.take(len).ok_or(HelloError::Incomplete)
}
