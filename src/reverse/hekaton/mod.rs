//! HEKATON: every user connection gets its own kernel TCP connection with TLS 1.3 out
//! of a warm pool that is reused, and an encrypted datagram lane beside them carries
//! short bursts with error correction, and user UDP. If the server has loaded the
//! optional accelerator (accel/), one shared model of the path steers all the TCP
//! connections; otherwise the kernel's BBR does it for each of them.
pub mod erasure;
pub mod lane;
pub mod link;
pub mod seal;
pub mod wide;

/// Version of the transport, independent of the TITAN version.
pub const VERSION: &str = "0.1.16";
/// Number both ends give a link, from its own TLS connection.
pub fn link_id(export: impl Fn(&[u8], &[u8]) -> Result<[u8; 32], String>) -> Result<u64, String> {
    let k = export(b"EXPORTER-titan-hekaton-link-v1", b"")?;
    Ok(u64::from_be_bytes(std::array::from_fn(|i| k[i])))
}
/// What only this transport takes from the TLS connection of a link.
pub enum Material {
    Control(seal::Secrets),
    Data(u64),
}
impl Material {
    pub fn new(control: bool, export: impl Fn(&[u8], &[u8]) -> Result<[u8; 32], String>) -> Result<Self, String> {
        if control { seal::Secrets::new(export).map(Self::Control) } else { link_id(export).map(Self::Data) }
    }
}
/// Idle links the Iran server keeps for later, and for how long it keeps more.
pub const KEEP: usize = 64;
pub const KEEP_MORE: std::time::Duration = std::time::Duration::from_secs(60);
