//! The few DNS message operations the tunnel needs. Answers from the resolver are never altered,
//! apart from restoring the query ID.

use std::net::IpAddr;

pub const HEADER_LEN: usize = 12;
pub const TYPE_A: u16 = 1;
pub const TYPE_AAAA: u16 = 28;
const TYPE_OPT: u16 = 41;
const TYPE_HTTPS: u16 = 65;
const FLAG_QR: u8 = 0x80;
const FLAG_TC: u8 = 0x02;
const FLAG_RA: u8 = 0x80;

fn be16(msg: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*msg.get(at)?, *msg.get(at + 1)?]))
}

/// Returns the offset after an encoded name.
fn skip_name(msg: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let len = *msg.get(at)? as usize;
        match len {
            0 => return Some(at + 1),
            1..=63 => at += 1 + len,
            0xc0.. => return (msg.len() >= at + 2).then_some(at + 2),
            _ => return None,
        }
    }
}

pub fn is_query(msg: &[u8]) -> bool {
    msg.len() >= HEADER_LEN && msg[2] & FLAG_QR == 0
}

pub fn id(msg: &[u8]) -> Option<u16> {
    be16(msg, 0)
}

pub fn set_id(msg: &mut [u8], id: u16) {
    msg[..2].copy_from_slice(&id.to_be_bytes());
}

/// End of the question section if the message holds exactly one question.
fn question_end(msg: &[u8]) -> Option<usize> {
    if be16(msg, 4)? != 1 {
        return None;
    }
    let end = skip_name(msg, HEADER_LEN)? + 4;
    (msg.len() >= end).then_some(end)
}

/// Whether an application asks for an IPv4 address, usually to connect to it at once.
pub fn is_address_query(query: &[u8]) -> bool {
    question_end(query).and_then(|end| be16(query, end - 4)) == Some(TYPE_A)
}

/// Empties a response down to header and question.
fn without_records(msg: &[u8], question_end: usize) -> Vec<u8> {
    let mut out = msg[..question_end].to_vec();
    out[6..HEADER_LEN].fill(0);
    out
}

/// For an AAAA query, the "no such record" answer used when the server has no IPv6.
pub fn aaaa_no_data(query: &[u8]) -> Option<Vec<u8>> {
    if !is_query(query) {
        return None;
    }
    let end = question_end(query)?;
    (be16(query, end - 4)? == TYPE_AAAA).then(|| no_data(query, end))
}

fn no_data(query: &[u8], question_end: usize) -> Vec<u8> {
    let mut answer = without_records(query, question_end);
    answer[2] = (answer[2] | FLAG_QR) & !FLAG_TC;
    answer[3] = FLAG_RA;
    answer
}

/// For a query that can yield IPv6 addresses, the same query for IPv4 addresses. HTTPS records
/// count because they hold address hints.
pub fn ipv4_lookup(query: &[u8]) -> Option<Vec<u8>> {
    if !is_query(query) {
        return None;
    }
    let at = question_end(query)? - 4;
    if !matches!(be16(query, at)?, TYPE_AAAA | TYPE_HTTPS) {
        return None;
    }
    let mut lookup = query.to_vec();
    lookup[at..at + 2].copy_from_slice(&TYPE_A.to_be_bytes());
    Some(lookup)
}

/// The "no such record" answer to `query` if the answer to its [`ipv4_lookup`] has an address.
pub fn no_data_if_ipv4(query: &[u8], ipv4_answer: &[u8]) -> Option<Vec<u8>> {
    let end = question_end(query)?;
    addresses(ipv4_answer).iter().any(IpAddr::is_ipv4).then(|| no_data(query, end))
}

/// Largest UDP answer the client accepts: its EDNS size, or 512 bytes.
pub fn udp_limit(query: &[u8]) -> usize {
    let edns = || {
        let mut at = question_end(query)?;
        let records = be16(query, 6)? as usize + be16(query, 8)? as usize + be16(query, 10)? as usize;
        for _ in 0..records {
            at = skip_name(query, at)?;
            if be16(query, at)? == TYPE_OPT {
                return be16(query, at + 2);
            }
            at += 10 + be16(query, at + 8)? as usize;
        }
        None
    };
    edns().unwrap_or(0).max(512) as usize
}

/// Truncated form of an answer; the client repeats the query over TCP.
pub fn truncate(answer: &[u8]) -> Vec<u8> {
    let end = question_end(answer).unwrap_or(HEADER_LEN);
    let mut out = without_records(answer, end);
    if end == HEADER_LEN {
        out[4..6].fill(0);
    }
    out[2] |= FLAG_TC;
    out
}

/// All IP addresses in the answer section. Aliases need no attention: a recursive resolver
/// includes the records they lead to.
pub fn addresses(answer: &[u8]) -> Vec<IpAddr> {
    let mut found = Vec::new();
    let mut collect = || {
        let mut at = question_end(answer)?;
        for _ in 0..be16(answer, 6)? {
            at = skip_name(answer, at)?;
            let data = at + 10;
            let end = data + be16(answer, at + 8)? as usize;
            let bytes = answer.get(data..end)?;
            match be16(answer, at)? {
                TYPE_A => found.extend(<[u8; 4]>::try_from(bytes).map(IpAddr::from)),
                TYPE_AAAA => found.extend(<[u8; 16]>::try_from(bytes).map(IpAddr::from)),
                _ => {}
            }
            at = end;
        }
        Some(())
    };
    // A damaged message still yields the records before the damage.
    let _ = collect();
    found
}

/// Builds a plain recursive query.
pub fn query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut msg = Vec::with_capacity(HEADER_LEN + name.len() + 6);
    msg.extend_from_slice(&id.to_be_bytes());
    msg.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.').filter(|label| !label.is_empty()) {
        msg.push(label.len() as u8);
        msg.extend_from_slice(label.as_bytes());
    }
    msg.push(0);
    msg.extend_from_slice(&qtype.to_be_bytes());
    msg.extend_from_slice(&[0, 1]);
    msg
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_edns(mut query: Vec<u8>, size: u16) -> Vec<u8> {
        query[11] = 1;
        query.extend_from_slice(&[0, 0, 41]);
        query.extend_from_slice(&size.to_be_bytes());
        query.extend_from_slice(&[0; 6]);
        query
    }

    #[test]
    fn only_aaaa_is_answered_locally() {
        let answer = aaaa_no_data(&with_edns(query(9, "example.com", 28), 1232)).unwrap();
        assert_eq!(id(&answer), Some(9));
        assert!(!is_query(&answer));
        assert_eq!(answer[3] & 0x0f, 0, "NOERROR");
        assert_eq!(&answer[4..12], [0, 1, 0, 0, 0, 0, 0, 0]);
        for qtype in [1, 65, 16] {
            assert!(aaaa_no_data(&query(9, "example.com", qtype)).is_none());
        }
    }

    #[test]
    fn udp_limit_follows_edns() {
        assert_eq!(udp_limit(&query(1, "a.b", 1)), 512);
        assert_eq!(udp_limit(&with_edns(query(1, "a.b", 1), 1232)), 1232);
        assert_eq!(udp_limit(&with_edns(query(1, "a.b", 1), 100)), 512);
    }

    /// An answer with an alias, an IPv4 and an IPv6 address.
    fn answer() -> Vec<u8> {
        let mut msg = query(1, "vpn.example.com", TYPE_A);
        msg[2] |= FLAG_QR;
        msg[7] = 3;
        let v6 = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        for (kind, data) in [(5, &[1, b'a', 0xc0, 12][..]), (TYPE_A, &[192, 0, 2, 7]), (TYPE_AAAA, &v6)] {
            msg.extend_from_slice(&[0xc0, 12]);
            msg.extend_from_slice(&kind.to_be_bytes());
            msg.extend_from_slice(&[0, 1, 0, 0, 0, 60, 0, data.len() as u8]);
            msg.extend_from_slice(data);
        }
        msg
    }

    #[test]
    fn addresses_are_found_behind_an_alias() {
        let expected: [IpAddr; 2] = ["192.0.2.7".parse().unwrap(), "2001:db8::1".parse().unwrap()];
        assert_eq!(addresses(&answer()), expected);
        assert!(addresses(&query(1, "example.com", TYPE_A)).is_empty());
    }

    #[test]
    fn ipv6_is_hidden_only_behind_ipv4_addresses() {
        for qtype in [28, 65] {
            let asked = with_edns(query(9, "vpn.example.com", qtype), 1232);
            assert_eq!(ipv4_lookup(&asked).unwrap(), with_edns(query(9, "vpn.example.com", 1), 1232));
            let hidden = no_data_if_ipv4(&asked, &answer()).unwrap();
            assert!(!is_query(&hidden) && id(&hidden) == Some(9));
            assert_eq!(&hidden[4..12], [0, 1, 0, 0, 0, 0, 0, 0]);
            assert_eq!(hidden[HEADER_LEN..], query(9, "vpn.example.com", qtype)[HEADER_LEN..]);
            let mut none = query(9, "vpn.example.com", 1);
            none[2] |= FLAG_QR;
            assert!(no_data_if_ipv4(&asked, &none).is_none());
        }
        for qtype in [1, 16] {
            assert!(ipv4_lookup(&query(9, "vpn.example.com", qtype)).is_none());
        }
    }

    #[test]
    fn malformed_messages_do_not_panic() {
        let full = answer();
        for cut in 0..full.len() {
            let _ = addresses(&full[..cut]);
        }
        let full = with_edns(query(1, "example.com", 28), 4096);
        for cut in 0..full.len() {
            let _ = aaaa_no_data(&full[..cut]);
            let _ = ipv4_lookup(&full[..cut]);
            let _ = udp_limit(&full[..cut]);
            if cut >= HEADER_LEN {
                let _ = truncate(&full[..cut]);
            }
        }
    }
}
