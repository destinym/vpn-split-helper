//! 极简 UDP DNS A 记录查询客户端（替代 `dig`，macOS / Windows 通用，零外部依赖）。

use crate::fsutil;
use std::collections::HashSet;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

fn build_query(id: u16, domain: &str) -> Option<Vec<u8>> {
    let domain = domain.trim_end_matches('.');
    if domain.is_empty() || domain.len() > 253 {
        return None;
    }
    let mut pkt = Vec::with_capacity(domain.len() + 18);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // RD
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
    Some(pkt)
}

fn skip_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *buf.get(pos)?;
        if len & 0xC0 == 0xC0 {
            buf.get(pos + 1)?;
            return Some(pos + 2);
        }
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xC0 != 0 {
            return None;
        }
        pos += 1 + len as usize;
    }
}

fn read_question_name(buf: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut total_len = 0usize;
    loop {
        let len = *buf.get(pos)?;
        if len == 0 {
            return Some((name, pos + 1));
        }
        if len & 0xC0 != 0 || len > 63 {
            return None;
        }
        pos += 1;
        let label_bytes = buf.get(pos..pos + len as usize)?;
        let label = std::str::from_utf8(label_bytes).ok()?;
        if !name.is_empty() {
            name.push('.');
            total_len += 1;
        }
        total_len += label.len();
        if total_len > 253 {
            return None;
        }
        name.push_str(label);
        pos += len as usize;
    }
}

fn parse_response(id: u16, expected_domain: &str, buf: &[u8]) -> Option<Vec<Ipv4Addr>> {
    if buf.len() < 12 || u16::from_be_bytes([buf[0], buf[1]]) != id {
        return None;
    }
    if buf[2] & 0x80 == 0 || buf[3] & 0x0F != 0 {
        return None; // 非响应包或 RCODE != 0
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    if qd != 1 {
        return None;
    }
    let (qname, next_pos) = read_question_name(buf, 12)?;
    let qmeta = buf.get(next_pos..next_pos + 4)?;
    let qtype = u16::from_be_bytes([qmeta[0], qmeta[1]]);
    let qclass = u16::from_be_bytes([qmeta[2], qmeta[3]]);
    if qtype != 1 || qclass != 1 || !qname.eq_ignore_ascii_case(expected_domain.trim_end_matches('.')) {
        return None;
    }
    let mut pos = next_pos + 4;
    let mut out = Vec::new();
    for _ in 0..an {
        pos = skip_name(buf, pos)?;
        let hdr = buf.get(pos..pos + 10)?;
        let rtype = u16::from_be_bytes([hdr[0], hdr[1]]);
        let rclass = u16::from_be_bytes([hdr[2], hdr[3]]);
        let rdlen = u16::from_be_bytes([hdr[8], hdr[9]]) as usize;
        pos += 10;
        let rdata = buf.get(pos..pos + rdlen)?;
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            out.push(Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]));
        }
        pos += rdlen;
    }
    Some(out)
}

/// 向指定 DNS 服务器查询 `domain` 的 A 记录，失败返回空列表。
pub fn query_a(domain: &str, server: Ipv4Addr, timeout: Duration) -> Vec<Ipv4Addr> {
    let id = fsutil::random_u64() as u16;
    let Some(pkt) = build_query(id, domain) else {
        return Vec::new();
    };
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return Vec::new();
    };
    let _ = sock.set_read_timeout(Some(timeout));
    let target = SocketAddr::new(server.into(), 53);
    if sock.send_to(&pkt, target).is_err() {
        return Vec::new();
    }
    let mut buf = [0u8; 1500];
    // 最多读取几次，丢弃来源不匹配、ID 不匹配或域名不匹配的报文
    for _ in 0..4 {
        match sock.recv_from(&mut buf) {
            Ok((n, from)) if from == target => {
                if let Some(ips) = parse_response(id, domain, &buf[..n]) {
                    let mut seen = HashSet::new();
                    return ips.into_iter().filter(|ip| seen.insert(*ip)).collect();
                }
            }
            Ok(_) => continue,
            Err(_) => break,
        }
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_query() {
        let q = build_query(0x1234, "a.bc").unwrap();
        assert_eq!(
            q,
            vec![
                0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 2, b'b', b'c', 0, 0, 1, 0, 1
            ]
        );
        assert!(build_query(1, "").is_none());
        assert!(build_query(1, "a..b").is_none());
    }

    #[test]
    fn test_parse_response() {
        let mut resp = build_query(0x1234, "a.bc").unwrap();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[7] = 2; // ANCOUNT = 2
        // answer 1: compressed name ptr -> offset 12, A record 1.2.3.4
        resp.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        // answer 2: CNAME (ignored)
        resp.extend_from_slice(&[0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xC0, 12]);
        assert_eq!(
            parse_response(0x1234, "a.bc", &resp),
            Some(vec![Ipv4Addr::new(1, 2, 3, 4)])
        );
        assert_eq!(parse_response(0x1234, "other.bc", &resp), None);
        assert_eq!(parse_response(0x9999, "a.bc", &resp), None);
        // NXDOMAIN
        resp[3] = 0x83;
        assert_eq!(parse_response(0x1234, "a.bc", &resp), None);
        // truncated
        assert_eq!(parse_response(0x1234, "a.bc", &resp[..5]), None);
    }
}
