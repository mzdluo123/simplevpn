//! The few DNS message operations the tunnel needs. Answers from the resolver are never altered,
//! apart from restoring the query ID.

pub const HEADER_LEN: usize = 12;
const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const TYPE_OPT: u16 = 41;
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
    if be16(query, end - 4)? != TYPE_AAAA {
        return None;
    }
    let mut answer = without_records(query, end);
    answer[2] = (answer[2] | FLAG_QR) & !FLAG_TC;
    answer[3] = FLAG_RA;
    Some(answer)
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

/// Builds a plain recursive query. Used by diagnostics and tests.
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

    #[test]
    fn malformed_messages_do_not_panic() {
        let full = with_edns(query(1, "example.com", 28), 4096);
        for cut in 0..full.len() {
            let _ = aaaa_no_data(&full[..cut]);
            let _ = udp_limit(&full[..cut]);
            if cut >= HEADER_LEN {
                let _ = truncate(&full[..cut]);
            }
        }
    }
}
