use std::{clone, net::{Ipv4Addr, SocketAddr, ToSocketAddrs}, process::exit, time::Duration};
use tun_rs::DeviceBuilder;

use stunclient::StunClient;
use tokio::{net::UdpSocket, time::sleep};

#[tokio::main]
async fn main() {
	// let dev = DeviceBuilder::new()
	// 	.name("test-tun")
	// 	.ipv4(Ipv4Addr::new(10, 124, 48, 13), 24, None)
	// 	.mtu(1400)
	// 	.build_async()?;

	// let mut buf = [0u8; 1500];
	// let len = dev.recv(&mut buf).await?;
	// println!("Получено байт: {}", len);

	// loop {}

	let Ok(socket) = UdpSocket::bind("0.0.0.0:0").await else {
		return println!("Не удалось занять адрес");
	};

	let Some(addr1) = "stun.sipnet.ru:3478"
		.to_socket_addrs()
		.ok()
		.and_then(|mut iter| iter.find(|a| a.is_ipv4()))
	else {
		return println!("рукожоп написал адрес");
	};

	let Some(addr2) = "178.36.15.224:17888"
		.to_socket_addrs()
		.ok()
		.and_then(|mut iter| iter.find(|a| a.is_ipv4()))
	else {
		return println!("рукожоп написал адрес");
	};


	let mut i: u32 = 0;
	loop {
		if i % 180 == 0 {
			let client = StunClient::new(addr1);
			match client.query_external_address_async(&socket).await {
				Ok(external_addr) => println!("[{}] Мой адрес: {}", i, external_addr),
				Err(e) => println!("[{}] Не удалось получить свой адрес: {}", i, e),
			}
		} else if i % 10 == 0 {
			let payload = b"Hello, server!";
			match socket.send_to(payload, addr2).await {
				Ok(_) => println!("[{}] Пакет успешно отправлен", i),
				Err(e) => println!("[{}] Ошибка отправки: {}", i, e),
			}
		}

		sleep(Duration::from_secs(1)).await;
		i += 1;
	}
}
