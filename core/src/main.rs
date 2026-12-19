use std::{fs, net::UdpSocket};

mod utils; 
use utils::use_stun;
mod abi;
use abi::load_lib;

const STUNS_PATH: &str = "stuns.txt";


fn main() {
	// Чтение файла стан серверов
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

	// проверка стан серверов
	for stun in &stuns {
		println!("Стан сервер: {stun}");
		let addr = match use_stun(&mut socket, stun) {
			Ok(addr) => addr,
			Err(e) => {println!("Ошибка при обращении к stun: {e}"); continue;}
		};
		println!("Ответ сервера: {addr}\n");
	}

	// Чтение библиотеки
	print!("\n");
	let (link, lib) = match load_lib() {
		Ok(x) => x,
		Err(e) => return println!("Ошибка при загрузке библиотеки: {e}")
	};

	// Проверка библиотеки
	let x = match link.add(5, 5) {
		Ok(x) => x,
		Err(e) => return println!("Ошибка при обращении: {e}")
	};
	println!("Результат из библиотеки: {x:?}");

}
