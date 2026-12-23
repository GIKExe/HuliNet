use std::{error::Error, net::Ipv4Addr, thread::sleep, time::Duration};

use crate::adapter::Adapter;


mod utils; 
// mod link;
mod adapter;

const STUNS_PATH: &str = "stuns.txt";


fn app() -> Result<(), Box<dyn Error>> {
	let adapter = Adapter::new(
		"norm-tun",
		Ipv4Addr::new(10, 11, 12, 13),
		8)?;
	println!("Адаптер создан!");
	sleep(Duration::from_mins(1));
	Ok(())
}

fn main() {
	match app() {
		Ok(()) => {},
		Err(e) => println!("Ошибка: {e}")
	}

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

	// // Чтение библиотеки link
	// print!("\n");
	// let (link, _lib) = match link_abi::load_lib() {
	// 	Ok(x) => x,
	// 	Err(e) => return println!("Ошибка при загрузке библиотеки: {e}")
	// };

	// // Проверка библиотеки
	// let x = match link.add(5, 5) {
	// 	Ok(x) => x,
	// 	Err(e) => return println!("Ошибка при обращении: {e}")
	// };
	// println!("Результат из библиотеки: {x:?}");
}
