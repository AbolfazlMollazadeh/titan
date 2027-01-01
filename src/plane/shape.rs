//! Ten more IP protocols that carry the sealed packets of a session, for lines that let one of
//! them through and nothing else. Each packet begins with a well-formed header of its protocol.
//!
//! These are carriers, not implementations: nothing here speaks to an IPsec, L2TP, SCTP or HIP
//! program of somebody else. Who the other end is and what it says is proven by the session
//! inside, never by these headers.
use std::net::Ipv4Addr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    Ah,
    Etherip,
    L2tp,
    Sixin4,
    Sctp,
    Dccp,
    Ipcomp,
    Udplite,
    Hip,
    Mpls,
    /// Only a path of FUSION: as a method of its own ESP is that of the kernel.
    Esp,
}
/// Longest header.
pub const MOST: usize = 40;
/// Marks what is ours where a protocol leaves a number free.
const MARK: u32 = 0x54 << 24;

/// Who sends, and what tells tunnels between the same two servers apart.
#[derive(Debug, Clone, Copy)]
pub struct Way {
    pub from: Ipv4Addr,
    pub to: Ipv4Addr,
    pub client: bool,
    pub tag: u16,
}

impl Shape {
    pub const ALL: [Self; 10] = [
        Self::Ah,
        Self::Etherip,
        Self::L2tp,
        Self::Sixin4,
        Self::Sctp,
        Self::Dccp,
        Self::Ipcomp,
        Self::Udplite,
        Self::Hip,
        Self::Mpls,
    ];
    /// The number in the IPv4 header.
    pub const fn protocol(self) -> u8 {
        match self {
            Self::Ah => 51,
            Self::Etherip => 97,
            Self::L2tp => 115,
            Self::Sixin4 => 41,
            Self::Sctp => 132,
            Self::Dccp => 33,
            Self::Ipcomp => 108,
            Self::Udplite => 136,
            Self::Hip => 139,
            Self::Mpls => 137,
            Self::Esp => 50,
        }
    }
    /// Length of the header.
    pub const fn front(self) -> usize {
        match self {
            Self::Ah => 24,
            Self::Etherip | Self::Dccp => 16,
            Self::L2tp | Self::Ipcomp | Self::Mpls => 4,
            Self::Sixin4 | Self::Hip => 40,
            Self::Sctp => 28,
            Self::Udplite | Self::Esp => 8,
        }
    }
    /// A word of the header that only packets of this tunnel and direction have: where, and what.
    /// Protocols with nothing but ports or a short number in it do not say the direction;
    /// the keys of the session do.
    pub fn word(self, client: bool, tag: u16) -> (usize, u32) {
        let (tag, dir) = (u32::from(tag), u32::from(client) << 16);
        match self {
            Self::Ah | Self::Etherip | Self::Sctp => (4, MARK | dir | tag),
            Self::L2tp | Self::Esp => (0, MARK | dir | tag),
            // End of the source address; of the sender's tag.
            Self::Sixin4 | Self::Hip => (20, MARK | dir | tag),
            Self::Dccp | Self::Udplite => (0, tag << 16 | tag),
            Self::Ipcomp => (0, 4 << 24 | tag),
            // Twenty bits of label, above the sixteen reserved ones; end of the stack, TTL.
            Self::Mpls => (0, (tag + 16) << 12 | 1 << 8 | 64),
        }
    }
    /// Write the header in front of what is already in `p`. `n`: this packet's number.
    pub fn write(self, p: &mut [u8], w: Way, n: u32) {
        let (front, len) = (self.front(), p.len());
        let (at, word) = self.word(w.client, w.tag);
        // The same word of the packets that come back, for fields that name the receiver.
        let back = self.word(!w.client, w.tag).1.to_be_bytes();
        let (word, n, tag) = (word.to_be_bytes(), n.to_be_bytes(), w.tag.to_be_bytes());
        p[..front].fill(0);
        match self {
            Self::Ah => {
                // IPv4 follows; length in words less two.
                p[..2].copy_from_slice(&[4, 4]);
                p[8..12].copy_from_slice(&n);
                // Twelve bytes stand for the check value; the real one is that of the session.
                if let Some(from) = len.checked_sub(12).filter(|f| *f >= front) {
                    p.copy_within(from..len, 12);
                }
            }
            Self::Etherip => {
                // Version 3, then an Ethernet frame with local addresses.
                p[..4].copy_from_slice(&[0x30, 0, 2, 0x54]);
                p[8..10].copy_from_slice(&[2, 0x54]);
                p[10..14].copy_from_slice(&back);
                p[14..16].copy_from_slice(&[0x88, 0xb5]);
            }
            Self::L2tp | Self::Ipcomp | Self::Mpls => {}
            // Behind the number of the association that of the packet.
            Self::Esp => p[4..8].copy_from_slice(&n),
            Self::Sixin4 => {
                p[0] = 0x60;
                p[4..6].copy_from_slice(&((len - front) as u16).to_be_bytes());
                // ESP follows, as far as anybody can see.
                p[6..8].copy_from_slice(&[50, 64]);
                p[8..14].copy_from_slice(&[0xfd, 0x74, 0x69, 0x74, 0x61, 0x6e]);
                p[24..30].copy_from_slice(&[0xfd, 0x74, 0x69, 0x74, 0x61, 0x6e]);
                p[36..40].copy_from_slice(&back);
            }
            Self::Sctp => {
                p[..2].copy_from_slice(&tag);
                p[2..4].copy_from_slice(&tag);
                // One whole chunk of data: type, first and last part, length, number.
                p[13] = 3;
                p[14..16].copy_from_slice(&((len - 12) as u16).to_be_bytes());
                p[16..20].copy_from_slice(&n);
                p[22..24].copy_from_slice(&n[2..]);
            }
            Self::Dccp => {
                // Header of four words, checksum over it alone, data with long numbers.
                p[4..9].copy_from_slice(&[4, 1, 0, 0, 2 << 1 | 1]);
                p[12..16].copy_from_slice(&n);
            }
            Self::Udplite => p[4..6].copy_from_slice(&8u16.to_be_bytes()),
            Self::Hip => {
                // No next header, four units of eight bytes after the first, UPDATE, version 2.
                p[..4].copy_from_slice(&[59, 4, 16, 0x21]);
                p[8..12].copy_from_slice(&[0x20, 1, 0, 0x20]);
                p[24..28].copy_from_slice(&[0x20, 1, 0, 0x20]);
                p[36..40].copy_from_slice(&back);
            }
        }
        p[at..at + 4].copy_from_slice(&word);
        // Checksums last.
        match self {
            Self::Sctp => {
                let c = crc32c(p);
                p[8..12].copy_from_slice(&c.to_le_bytes());
            }
            Self::Dccp | Self::Udplite | Self::Hip => {
                let covered = if self == Self::Hip { len } else { front };
                let pseudo =
                    u64::from(u32::from(w.from)) + u64::from(u32::from(w.to)) + u64::from(self.protocol()) + len as u64;
                let c = super::raw::fold(super::raw::sum(pseudo, &p[..covered]));
                // Zero would mean that there is none.
                let c = if c == 0 { 0xffff } else { c };
                let at = if self == Self::Hip { 4 } else { 6 };
                p[at..at + 2].copy_from_slice(&c.to_be_bytes());
            }
            _ => {}
        }
    }
}

const CRC: [[u32; 256]; 8] = {
    let mut t = [[0u32; 256]; 8];
    let mut i = 0;
    while i < 256 {
        let (mut c, mut k) = (i as u32, 0);
        while k < 8 {
            c = if c & 1 == 1 { c >> 1 ^ 0x82f6_3b78 } else { c >> 1 };
            k += 1;
        }
        t[0][i] = c;
        i += 1;
    }
    let mut j = 1;
    while j < 8 {
        let mut i = 0;
        while i < 256 {
            let c = t[j - 1][i];
            t[j][i] = c >> 8 ^ t[0][(c & 255) as usize];
            i += 1;
        }
        j += 1;
    }
    t
};
/// Castagnoli, as SCTP has it. Eight bytes at a time.
fn crc32c(p: &[u8]) -> u32 {
    let mut c = u32::MAX;
    let mut eights = p.chunks_exact(8);
    for b in &mut eights {
        let a = c ^ u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let a = a.to_le_bytes();
        c = CRC[7][usize::from(a[0])]
            ^ CRC[6][usize::from(a[1])]
            ^ CRC[5][usize::from(a[2])]
            ^ CRC[4][usize::from(a[3])]
            ^ CRC[3][usize::from(b[4])]
            ^ CRC[2][usize::from(b[5])]
            ^ CRC[1][usize::from(b[6])]
            ^ CRC[0][usize::from(b[7])];
    }
    for b in eights.remainder() {
        c = c >> 8 ^ CRC[0][((c ^ u32::from(*b)) & 255) as usize];
    }
    !c
}

#[cfg(test)]
mod tests {
    use super::super::raw::{fold, sum};
    use super::*;

    #[test]
    fn castagnoli() {
        assert_eq!(crc32c(b"123456789"), 0xe306_9283);
        assert_eq!(crc32c(&[0; 32]), 0x8a91_36aa); // RFC 3720
    }
    #[test]
    fn headers_are_whole_and_checksums_right() {
        let w = Way { from: [192, 0, 2, 1].into(), to: [198, 51, 100, 7].into(), client: true, tag: 51820 };
        let mut numbers: Vec<_> = Shape::ALL.iter().map(|s| s.protocol()).collect();
        for s in Shape::ALL.into_iter().chain([Shape::Esp]) {
            assert!(s.front() <= MOST);
            for len in [0usize, 5, 1301] {
                let body: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
                let mut p = vec![0xee; s.front()];
                p.extend(&body);
                s.write(&mut p, w, 9);
                assert_eq!(p[s.front()..], body[..]);
                let (at, word) = s.word(true, 51820);
                assert_eq!(p[at..at + 4], word.to_be_bytes(), "{s:?}");
                let pseudo = |n: usize| {
                    u64::from(u32::from(w.from)) + u64::from(u32::from(w.to)) + u64::from(s.protocol()) + n as u64
                };
                match s {
                    Shape::Sctp => {
                        let c: [u8; 4] = p[8..12].try_into().unwrap();
                        p[8..12].fill(0);
                        assert_eq!(crc32c(&p).to_le_bytes(), c);
                    }
                    Shape::Dccp | Shape::Udplite => assert_eq!(fold(sum(pseudo(p.len()), &p[..s.front()])), 0),
                    Shape::Hip => assert_eq!(fold(sum(pseudo(p.len()), &p)), 0),
                    _ => {}
                }
            }
        }
        numbers.sort_unstable();
        assert_eq!(numbers, [33, 41, 51, 97, 108, 115, 132, 136, 137, 139]);
    }
}
