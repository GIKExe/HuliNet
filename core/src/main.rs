// ===== Проверка HoleNet VK Link (holenet_link.dll) =====
//
// exe:
//  1. найти DLL строго рядом с .exe;
//  2. загрузить через libloading;
//  3. вызвать init(buf, cap) — ждём 0 (токен загружен), иначе печатаем текст ошибки;
//  4. вызвать test() — реальный запрос к VK (messages.send).

use std::{
	ffi::{c_char, CStr},
	path::PathBuf,
};

use libloading::Library;

/// Имя библиотеки HoleNet VK Link.
const DLL_NAME: &str = "hnet_link.dll";

/// DLL ищем только рядом с .exe.
fn find_dll() -> Option<PathBuf> {
	let exe = std::env::current_exe().ok()?;
	let dir = exe.parent()?;
	let path = dir.join(DLL_NAME);
	path.is_file().then_some(path)
}

fn main() {
	// 1) DLL должна лежать рядом с hnet.exe.
	let Some(path) = find_dll() else {
		eprintln!("`{DLL_NAME}` не найдена — положи её рядом с hnet.exe");
		return;
	};

	// 2) Загружаем.
	let lib = match unsafe { Library::new(&path) } {
		Ok(lib) => lib,
		Err(e) => {
			eprintln!("Не удалось загрузить `{}`: {e}", path.display());
			return;
		}
	};
	println!("DLL загружена: {}", path.display());

	// 3) init: 0 — успех; иначе текст ошибки в buf.
	let init: libloading::Symbol<unsafe extern "C" fn(*mut c_char, i32) -> i32> =
		match unsafe { lib.get(b"init\0") } {
			Ok(s) => s,
			Err(e) => {
				eprintln!("В DLL нет экспорта `init`: {e}");
				return;
			}
		};
	let mut buf = [0i8; 512];
	let rc = unsafe { init(buf.as_mut_ptr(), buf.len() as i32) };
	if rc != 0 {
		let msg = unsafe { CStr::from_ptr(buf.as_ptr()) }.to_string_lossy();
		eprintln!("init вернул ошибку (rc={rc}): {msg}");
		return;
	}
	println!("init: OK (токен загружен)");

	// 4) test: настоящий запрос к VK. Вызываем из синхронного main —
	//    внутри DLL свой рантайм, так что конфликтов с чужим контекстом нет.
	let test: libloading::Symbol<unsafe extern "C" fn()> = match unsafe { lib.get(b"test\0") } {
		Ok(s) => s,
		Err(e) => {
			eprintln!("В DLL нет экспорта `test`: {e}");
			return;
		}
	};
	unsafe { test() };
}

/* ===== Старый тестовый код (STUN/TUN) — закомментирован как нерабочий =====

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

===== */