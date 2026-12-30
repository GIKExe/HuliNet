use std::error::Error;
use std::ffi::CString;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use libloading::Library;

pub fn sym<T: Copy>(lib: &Library, name: &str) -> Result<T, String> {
	let c_name = match CString::new(name) {
		Ok(v) => v,
		Err(e) => return Err(e.to_string())
	};
	unsafe { lib.get::<T>(c_name) }
		.map(|s| *s)
		.map_err(|e| format!("в библиотеке нет экспорта `{}`: {e}", name))
}

// Путь к файлу рядом с hnet.exe: все файлы программы лежат в одном
// каталоге, и запуск из другого текущего каталога их не ломает
pub fn near_exe(name: &str) -> PathBuf {
	std::env::current_exe()
		.ok()
		.and_then(|exe| exe.parent().map(|dir| dir.join(name)))
		.unwrap_or_else(|| PathBuf::from(name))
}

#[cfg(windows)]
#[link(name = "Kernel32")]
unsafe extern "system" {
	fn GetStdHandle(handle: u32) -> *mut std::ffi::c_void;
	fn GetConsoleMode(handle: *mut std::ffi::c_void, mode: *mut u32) -> i32;
	fn SetConsoleMode(handle: *mut std::ffi::c_void, mode: u32) -> i32;
}

// Включаем VT-обработку в терминале: без неё escape-последовательности
// перезаписи панели будут видны как мусор. На Unix терминалы понимают
// escape-коды по умолчанию — ничего включать не нужно
#[cfg(windows)]
pub fn enable_ansi() {
	const ENABLE_VIRTUAL_TERMINAL_PROCESSING: u32 = 0x0004;
	unsafe {
		let stdout = GetStdHandle((-11i32) as u32); // STD_OUTPUT_HANDLE
		let mut mode = 0u32;
		if GetConsoleMode(stdout, &mut mode) != 0 {
			SetConsoleMode(stdout, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
		}
	}
}

#[cfg(unix)]
pub fn enable_ansi() {}

// Миллисекунды с начала эпохи Unix — метки времени и расчёты интервалов
pub fn now_millis() -> u64 {
	SystemTime::now()
		.duration_since(UNIX_EPOCH)
		.unwrap_or_default()
		.as_millis() as u64
}

// Останавливаем поток и ждём его завершения
pub fn stop(shutdown: &AtomicBool, handle: JoinHandle<()>) {
	shutdown.store(true, Ordering::Relaxed);
	let _ = handle.join();
}

// Ник: от 4 до 16 символов, без пробелов и точки с запятой
pub fn validate_nick(nick: &str) -> Result<(), String> {
	let length = nick.chars().count();
	if !(4..=16).contains(&length) {
		return Err(format!("ник должен быть от 4 до 16 символов (получено {length})"));
	}
	if nick.contains(';') || nick.chars().any(char::is_whitespace) {
		return Err("ник не должен содержать пробелы и точку с запятой «;»".to_string());
	}
	Ok(())
}

// Адрес адаптера в зоне 10.0.0.0/8 по хешу ника (FNV-1a — детерминированный,
// один и тот же ник всегда даёт один и тот же адрес)
pub fn tun_ip(nick: &str) -> Ipv4Addr {
	// хеш не должен давать невалидные адреса: 10.0.0.0 — адрес сети,
	// 10.255.255.255 — широковещательный. При попадании на них
	// добавляем соль и пересчитываем — для одного ника результат
	// всегда одинаковый
	for salt in 0u32.. {
		let mut hash: u32 = 0x811C_9DC5 ^ salt.wrapping_mul(0x9E37_79B9);
		for byte in nick.as_bytes() {
			hash ^= u32::from(*byte);
			hash = hash.wrapping_mul(0x0100_0193);
		}
		let last = hash & 0x00FF_FFFF;
		if last != 0 && last != 0x00FF_FFFF {
			return Ipv4Addr::new(
				10,
				(last & 0xFF) as u8,
				((last >> 8) & 0xFF) as u8,
				((last >> 16) & 0xFF) as u8,
			);
		}
	}
	unreachable!("валидный адрес найдётся")
}

// Файл со списком STUN-серверов (по одному в строке)
pub const STUNS_PATH: &str = "stuns.txt";

// Список STUN-серверов из файла; если файл пуст — сервер по умолчанию
pub fn stun_servers() -> Vec<String> {
	let stuns: Vec<String> = std::fs::read_to_string(near_exe(STUNS_PATH))
		.unwrap_or_default()
		.lines()
		.map(str::trim)
		.filter(|line| {
			!line.is_empty()
				&& !line.starts_with('#')
				// после последней двоеточия должен быть числовой порт
				&& line.rsplit_once(':').is_some_and(|(_, port)| !port.is_empty() && port.chars().all(|c| c.is_ascii_digit()))
		})
		.map(String::from)
		.collect();

	if stuns.is_empty() {
		return vec!["stun.l.google.com:19302".to_string()];
	}
	stuns
}

// Один STUN-запрос (Binding Request) и разбор ответа (RFC 5389)
pub fn stun_query(socket: &UdpSocket, server: &str) -> Result<SocketAddr, Box<dyn Error>> {
	let mut tid = [0u8; 12];
	tid[..8].copy_from_slice(&now_millis().to_ne_bytes());
	tid[8..].copy_from_slice(&std::process::id().to_ne_bytes());

	let mut req = [0u8; 20];
	req[0..2].copy_from_slice(&[0x00, 0x01]);             // Binding Request
	req[2..4].copy_from_slice(&[0x00, 0x00]);             // без атрибутов
	req[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]); // magic cookie
	req[8..20].copy_from_slice(&tid);                    // transaction id

	socket.send_to(&req, server)?;

	socket.set_read_timeout(Some(Duration::from_secs(5)))?;
	let mut buf = [0u8; 1024];
	// На Windows истечение read-таймаута даёт 10060 (TimedOut),
	// на Unix — WouldBlock; в обоих случаях это «ответа нет»
	let n = match socket.recv(&mut buf) {
		Ok(n) => n,
		Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
			return Err("таймаут ожидания ответа STUN".into());
		},
		Err(e) => return Err(e.into()),
	};

	if n < 20 || buf[0] != 0x01 {
		return Err("некорректный ответ STUN".into());
	}
	// ответ должен относиться к нашему запросу
	if buf[8..20] != tid {
		return Err("ответ STUN не совпал с запросом".into());
	}
	let attr_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
	if n < 20 + attr_len {
		return Err("ответ STUN короче заявленной длины".into());
	}

	let attrs = &buf[20..20 + attr_len];
	let mut i = 0;
	while i + 4 <= attrs.len() {
		let attr_type = u16::from_be_bytes([attrs[i], attrs[i + 1]]);
		let len = u16::from_be_bytes([attrs[i + 2], attrs[i + 3]]) as usize;
		i += 4;
		if i + len > attrs.len() {
			break;
		}
		let value = &attrs[i..i + len];
		i += len;

		// 0x0001 — MAPPED-ADDRESS, 0x0020 — XOR-MAPPED-ADDRESS
		if attr_type != 0x0001 && attr_type != 0x0020 {
			continue;
		}

		// байт 0 — зарезервированный, байт 1 — семейство адресов;
		// без проверки длины чтение вышло бы за границу атрибута
		if value.len() < 4 {
			continue;
		}
		let family = value[1];
		let addr_len = match family {
			0x01 => 4,  // IPv4
			0x02 => 16, // IPv6
			_ => continue,
		};
		if value.len() < 4 + addr_len {
			continue;
		}

		let mut port = u16::from_be_bytes([value[2], value[3]]);
		let mut addr = [0u8; 16];
		addr[..addr_len].copy_from_slice(&value[4..4 + addr_len]);

		// В XOR-MAPPED-ADDRESS адрес ксорится с magic cookie
		// (для IPv6 — с конкатенацией cookie и transaction id)
		if attr_type == 0x0020 {
			port ^= u16::from_be_bytes([req[4], req[5]]);
			let mut key = [0u8; 16];
			key[..4].copy_from_slice(&req[4..8]);
			key[4..].copy_from_slice(&tid);
			for (j, byte) in addr.iter_mut().enumerate() {
				*byte ^= key[j];
			}
		}

		let socket_addr = if family == 0x01 {
			let mut octets = [0u8; 4];
			octets.copy_from_slice(&addr[..4]);
			SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(octets), port))
		} else {
			SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(addr), port, 0, 0))
		};
		return Ok(socket_addr);
	}

	Err("в ответе STUN нет адреса".into())
}