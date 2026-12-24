use std::{error::Error, net::Ipv4Addr, thread::sleep, time::Duration};
use std::fmt::Write;

use crate::{adapter::Adapter, link::Link};


mod utils; 
mod link;
mod adapter;

const STUNS_PATH: &str = "stuns.txt";


fn app() -> Result<(), Box<dyn Error>> {
	// // Чтение файла стан серверов
	// let mut stuns: Vec<String> = match fs::read_to_string(STUNS_PATH) {
	// 	Ok(path) => path,
	// 	Err(e) => return println!("Ошибка чтения файла {STUNS_PATH}: {e}")
	// }.lines().map(str::to_string).collect();

	// stuns.retain(|stun|
	// 	stun.contains(":") && !stun.starts_with("#")
	// );

	// let mut socket = match UdpSocket::bind("0.0.0.0:0") {
	// 	Ok(socket) => socket,
	// 	Err(e) => return println!("Ошибка при инициализации сокета: {e}")
	// };

	// // проверка стан серверов
	// for stun in &stuns {
	// 	println!("Стан сервер: {stun}");
	// 	let addr = match use_stun(&mut socket, stun) {
	// 		Ok(addr) => addr,
	// 		Err(e) => {println!("Ошибка при обращении к stun: {e}"); continue;}
	// 	};
	// 	println!("Ответ сервера: {addr}\n");
	// }

	// println!("Запуск");
	// let mut link = Link::new()?;
	// println!("Вызов функции");
	// let x = link.send("azu")?;
	// println!("Число на выходе: {x}");
	
	let adapter = Adapter::new(
		"norm-tun",
		Ipv4Addr::new(10, 11, 12, 13),
		8)?;
	println!("Адаптер создан!");
	let mut counter = 0u32;
	loop {
		let data = adapter.recive_packet()?;
		counter += 1;
		println!("\n Пакет: {counter}. Размер: {}\n", data.len());
		println!("{}", format_wireshark_dump(&data));
	}
	// sleep(Duration::from_mins(1));
	// Ok(())
}


fn format_wireshark_dump(bytes: &[u8]) -> String {
	let mut out = String::new();

	for (line_idx, chunk) in bytes.chunks(16).enumerate() {
		let offset = line_idx * 16;
		let _ = write!(out, "{offset:04x}  ");

		for i in 0..16 {
			if i == 8 {
				out.push(' ');
			}
			if let Some(&b) = chunk.get(i) {
				let _ = write!(out, "{b:02x} ");
			} else {
				out.push_str("   ");
			}
		}

		out.push(' ');
		for &b in chunk {
			let ch = if b.is_ascii_graphic() || b == b' ' {
				b as char
			} else {
				'.'
			};
			out.push(ch);
		}
		out.push('\n');
	}

	out
}


fn main() {
	match app() {
		Ok(()) => {},
		Err(e) => println!("Ошибка: {e}")
	}
}
