use std::error::Error;
use std::net::{UdpSocket, ToSocketAddrs, SocketAddr};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

use libloading::Library;


pub fn use_stun(
    socket: &mut UdpSocket,
    server: impl ToSocketAddrs,
) -> Result<SocketAddr, Box<dyn Error>> {
    let mut req = [0u8; 20];

    req[0..2].copy_from_slice(&[0x00, 0x01]); // method type (binding request)
    req[2..4].copy_from_slice(&[0x00, 0x00]); // message length (no attributes)
    req[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]); // magic cookie
    req[8..].copy_from_slice(&[54; 12]); // transaction id

    if socket.send_to(&req, server)? != 20 {
        return Err("die".into());
    }

    let mut resp = [0; 1024];

    socket.recv(&mut resp)?; // recv da resp

    if resp[0] != 0x01 {
        return Err("not response to respond".into());
    }

    let message_length = u16::from_be_bytes(resp[2..4].try_into()?) as usize;
    let message = &resp[20..(20 + message_length)];

    let mut i = 0;

    while i < message_length {
        let x = message[i + 1]; // first byte is 0x00
        i += 2;

        let length = u16::from_be_bytes([message[i], message[i + 1]]) as usize;
        i += 2;

        if !&[0x20, 0x01].contains(&x) {
            // xor-mapped-address/mapped-address
            i += length;
            continue;
        }

        let family = message[i + 1];
        let mut port = u16::from_be_bytes(message[(i + 2)..(i + 4)].try_into()?);
        let address = match family {
            0x01 => &message[(i + 4)..(i + 4 + 4)],  // ipv4
            0x02 => &message[(i + 4)..(i + 4 + 16)], // ipv6
            _ => return Err("wtf is this address dude".into()),
        };
        let mut address = Vec::from(address);

        // xoring if need to xor
        if x == 0x20 {
            port ^= u16::from_be_bytes([req[4], req[5]]);
            for i in 0..address.len() {
                address[i] ^= req[4 + i];
            }
        }

        return Ok(match family {
            0x01 => SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from_octets(address.as_slice().try_into()?),
                port,
            )),
            0x02 => SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from_octets(address.as_slice().try_into()?),
                port,
                0,
                0,
            )),
            _ => return Err("wtf is this address dude".into()),
        });
    }

    Err("die".into())
}


pub fn sym<T: Copy>(lib: &Library, name: &[u8]) -> Result<T, String> {
	unsafe { lib.get::<T>(name) }
		.map(|s| *s)
		.map_err(|e| format!("в DLL нет экспорта `{}`: {e}", String::from_utf8_lossy(name)))
}
