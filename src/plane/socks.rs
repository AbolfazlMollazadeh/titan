//! Client side of SOCKS5 (RFC 1928, RFC 1929): only the relay for datagrams.
use crate::config::Secret;
use crate::options::Socks;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// `USER:PASSWORD`; the user name has no colon.
pub fn valid_login(s: &str) -> bool {
    s.split_once(':').is_some_and(|(u, p)| (1..=255).contains(&u.len()) && (1..=255).contains(&p.len()))
        && !s.chars().any(char::is_control)
}

/// The relay exists for as long as this is kept.
pub struct Relay {
    pub at: SocketAddr,
    control: TcpStream,
}
/// What stands in front of every datagram to the relay.
pub fn header(to: SocketAddr) -> Vec<u8> {
    let mut h = vec![0, 0, 0];
    match to.ip() {
        IpAddr::V4(a) => {
            h.push(1);
            h.extend(a.octets());
        }
        IpAddr::V6(a) => {
            h.push(4);
            h.extend(a.octets());
        }
    }
    h.extend(to.port().to_be_bytes());
    h
}
/// Length of the header of a datagram from the relay, if it is one for us.
pub fn strip(b: &[u8]) -> Option<usize> {
    let h = b.get(..4)?;
    // Fragments are not used by anybody and not reassembled here.
    (h[..3] == [0, 0, 0]).then_some(())?;
    let n = match h[3] {
        1 => 10,
        4 => 22,
        3 => 7 + usize::from(*b.get(4)?),
        _ => return None,
    };
    (b.len() >= n).then_some(n)
}

async fn address(s: &mut TcpStream) -> io::Result<SocketAddr> {
    let ip = match s.read_u8().await? {
        1 => {
            let mut b = [0; 4];
            s.read_exact(&mut b).await?;
            IpAddr::from(Ipv4Addr::from(b))
        }
        4 => {
            let mut b = [0; 16];
            s.read_exact(&mut b).await?;
            Ipv6Addr::from(b).into()
        }
        _ => return Err(io::Error::other("the proxy names its relay in an unknown way")),
    };
    Ok(SocketAddr::new(ip, s.read_u16().await?))
}

impl Relay {
    pub async fn open(c: &Socks) -> Result<Self, String> {
        let work = async {
            let mut s = TcpStream::connect(c.proxy).await.map_err(|e| format!("cannot be reached ({e})"))?;
            let r = Self::ask(&mut s, c.auth.as_ref()).await;
            let mut at = r.map_err(|e| e.to_string())?;
            if at.ip().is_unspecified() {
                at.set_ip(c.proxy.ip());
            }
            Ok(Self { at, control: s })
        };
        let r = tokio::time::timeout(Duration::from_secs(10), work).await;
        r.unwrap_or_else(|_| Err("does not answer".into()))
            .map_err(|e: String| format!("SOCKS5 proxy {}: {e}", c.proxy))
    }
    async fn ask(s: &mut TcpStream, auth: Option<&Secret>) -> io::Result<SocketAddr> {
        let no = |t: &str| Err(io::Error::other(t.to_string()));
        // Without a login only "none" is offered, with one only that: the proxy cannot
        // choose to skip it unnoticed.
        let method = if auth.is_some() { 2 } else { 0 };
        s.write_all(&[5, 1, method]).await?;
        let mut r = [0; 2];
        s.read_exact(&mut r).await?;
        if r[0] != 5 {
            return no("this is not a SOCKS5 proxy");
        }
        if r[1] != method {
            return no(if auth.is_some() {
                "it does not take a user name and password"
            } else {
                "it asks for a login"
            });
        }
        if let Some((u, p)) = auth.and_then(|a| a.0.split_once(':')) {
            let mut m = vec![1, u.len() as u8];
            m.extend(u.as_bytes());
            m.push(p.len() as u8);
            m.extend(p.as_bytes());
            s.write_all(&m).await?;
            s.read_exact(&mut r).await?;
            if r[1] != 0 {
                return no("the login was refused");
            }
        }
        // UDP ASSOCIATE; our own address is not known in front of a NAT.
        s.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        let mut h = [0; 3];
        s.read_exact(&mut h).await?;
        match h[1] {
            0 => address(s).await,
            2 => no("its rules do not allow this"),
            7 => no("it cannot relay UDP, which this method needs"),
            n => no(&format!("it refused to relay UDP (code {n})")),
        }
    }
    /// Ends when the proxy takes the relay away.
    pub async fn over(&mut self) -> String {
        let mut b = [0; 64];
        while self.control.read(&mut b).await.is_ok_and(|n| n > 0) {}
        "the SOCKS5 proxy closed the relay".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    async fn proxy(answers: Vec<(usize, Vec<u8>)>) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            for (n, reply) in answers {
                let mut b = vec![0; n];
                s.read_exact(&mut b).await.unwrap();
                s.write_all(&reply).await.unwrap();
            }
            let _ = s.read(&mut [0; 9]).await;
        });
        a
    }
    #[tokio::test]
    async fn relay_with_and_without_login() {
        let ok = vec![5, 0, 0, 1, 0, 0, 0, 0, 0x1f, 0x90];
        let a = proxy(vec![(3, vec![5, 0]), (10, ok.clone())]).await;
        let r = Relay::open(&Socks { proxy: a, auth: None }).await.unwrap();
        assert_eq!(r.at, "127.0.0.1:8080".parse().unwrap(), "0.0.0.0 means the proxy itself");
        let a = proxy(vec![(3, vec![5, 2]), (3 + 2 + 5, vec![1, 0]), (10, ok)]).await;
        let auth = Some(Secret("me:hunte".into()));
        assert!(Relay::open(&Socks { proxy: a, auth: auth.clone() }).await.is_ok());
        for (say, answers) in [
            ("asks for a login", vec![(3, vec![5, 255])]),
            ("cannot relay UDP", vec![(3, vec![5, 0]), (10, vec![5, 7, 0])]),
            ("not a SOCKS5", vec![(3, b"HT".to_vec())]),
        ] {
            let e = Relay::open(&Socks { proxy: proxy(answers).await, auth: None }).await.err().unwrap();
            assert!(e.contains(say), "{e}");
        }
        let e = Relay::open(&Socks { proxy: proxy(vec![(3, vec![5, 2]), (10, vec![1, 1])]).await, auth }).await;
        let e = e.err().unwrap();
        assert!(e.contains("login was refused") && !e.contains("hunte"), "{e}");
    }
    #[test]
    fn headers() {
        for a in ["192.0.2.1:51820", "[2001:db8::1]:9"] {
            let h = header(a.parse().unwrap());
            assert_eq!(strip(&h), Some(h.len()));
            assert_eq!(strip(&h[..h.len() - 1]), None);
        }
        assert_eq!(strip(&[0, 0, 1, 1, 0, 0, 0, 0, 0, 0]), None, "fragment");
        assert!(
            valid_login("a:b")
                && !valid_login("ab")
                && !valid_login(":b")
                && !valid_login("a:")
                && !valid_login("a:b\n")
        );
    }
}
