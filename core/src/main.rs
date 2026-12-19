use std::{fs, net::UdpSocket};

mod utils; 
use utils::use_stun;

const STUNS_PATH: &str = "stuns.txt";


fn main() {
	let mut stuns: Vec<String> = match fs::read_to_string(STUNS_PATH) {
		Ok(path) => path,
		Err(e) => return println!("Ошибка чтения файла {STUNS_PATH}: {e}")
	}.lines().map(str::to_string).collect();

	stuns.retain(|stun|
		stun.contains(":") && !stun.starts_with("#")
	);

	let mut socket = match UdpSocket::bind("0.0.0.0:0") {
		Ok(socket) => socket,
		Err(e) => return println!("Ошибка при инициализации сокета: {e}")
	};

	for stun in &stuns {
		println!("Стан сервер: {stun}");
		let addr = match use_stun(&mut socket, stun) {
			Ok(addr) => addr,
			Err(e) => return println!("Ошибка при обращении к stun: {e}")
		};
		println!("Ответ сервера: {addr}\n");
	}
}
