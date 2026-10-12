//! DIOCNATLOOK: asks pf where a redirected connection/datagram was originally headed.
//! Layout per XNU bsd/net/pfvar.h (identical on macOS 14, 15 and 26): 84 bytes; UDP lookups
//! need `proto_variant = 1` (PF_EXTFILTER_APD) or they fail with ENOENT.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;

use crate::engine::OriginalDst;

const DIOCNATLOOK: libc::c_ulong = 0xC054_4417; // _IOWR('D', 23, struct pfioc_natlook)
const PF_OUT: u8 = 2;

#[repr(C, align(4))]
#[derive(Clone, Copy, Default)]
struct PfAddr([u8; 16]);

#[repr(C)]
#[derive(Clone, Copy)]
union PfStateXport {
    port: u16,
    call_id: u16,
    spi: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PfiocNatlook {
    saddr: PfAddr,
    daddr: PfAddr,
    rsaddr: PfAddr,
    rdaddr: PfAddr,
    sxport: PfStateXport,
    dxport: PfStateXport,
    rsxport: PfStateXport,
    rdxport: PfStateXport,
    af: u8,
    proto: u8,
    proto_variant: u8,
    direction: u8,
}

const _: () = assert!(std::mem::size_of::<PfiocNatlook>() == 84);

fn addr_bytes(ip: IpAddr) -> PfAddr {
    let mut a = PfAddr::default();
    match ip {
        IpAddr::V4(v4) => a.0[..4].copy_from_slice(&v4.octets()),
        IpAddr::V6(v6) => a.0.copy_from_slice(&v6.octets()),
    }
    a
}

pub struct NatLook {
    fd: std::fs::File,
}

impl NatLook {
    pub fn open() -> anyhow::Result<NatLook> {
        let fd =
            std::fs::File::open("/dev/pf").map_err(|e| anyhow::anyhow!("cannot open /dev/pf: {e} (run as root)"))?;
        Ok(NatLook { fd })
    }

    fn lookup_variant(
        &self,
        client: SocketAddr,
        local: SocketAddr,
        tcp: bool,
        variant: u8,
    ) -> std::io::Result<SocketAddr> {
        let mut nl = PfiocNatlook {
            saddr: addr_bytes(client.ip()),
            daddr: addr_bytes(local.ip()),
            rsaddr: PfAddr::default(),
            rdaddr: PfAddr::default(),
            sxport: PfStateXport { port: client.port().to_be() },
            dxport: PfStateXport { port: local.port().to_be() },
            rsxport: PfStateXport { spi: 0 },
            rdxport: PfStateXport { spi: 0 },
            af: if client.is_ipv4() { libc::AF_INET as u8 } else { libc::AF_INET6 as u8 },
            proto: if tcp { libc::IPPROTO_TCP as u8 } else { libc::IPPROTO_UDP as u8 },
            proto_variant: variant,
            direction: PF_OUT,
        };
        let rc = unsafe { libc::ioctl(self.fd.as_raw_fd(), DIOCNATLOOK, &mut nl as *mut PfiocNatlook) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let port = u16::from_be(unsafe { nl.rdxport.port });
        let ip = if client.is_ipv4() {
            IpAddr::V4(Ipv4Addr::new(nl.rdaddr.0[0], nl.rdaddr.0[1], nl.rdaddr.0[2], nl.rdaddr.0[3]))
        } else {
            IpAddr::V6(Ipv6Addr::from(nl.rdaddr.0))
        };
        Ok(SocketAddr::new(ip, port))
    }
}

impl OriginalDst for NatLook {
    fn lookup(&self, client: SocketAddr, local: SocketAddr, tcp: bool) -> Option<SocketAddr> {
        if client.ip().is_unspecified() || client.port() == 0 {
            return None;
        }
        let variants: &[u8] = if tcp { &[0] } else { &[1, 2, 3] };
        for &v in variants {
            match self.lookup_variant(client, local, tcp, v) {
                Ok(dst) if !dst.ip().is_unspecified() && dst.port() != 0 => return Some(dst),
                Ok(_) => return None,
                Err(e) if e.raw_os_error() == Some(libc::ENOENT) => continue,
                Err(_) => return None,
            }
        }
        None
    }
}
