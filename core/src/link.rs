// ===== Линк-слой: hnet_link.dll (универсальные C-ABI экспорты) =====
//
// Все вызовы DLL блокирующие — обёрнуты в spawn_blocking (функция blocking).

use std::ffi::{c_char, CStr};

use libloading::Library;

use crate::state::exe_dir;

/// Имя DLL: ищется строго рядом с .exe.
pub const DLL_NAME: &str = "hnet_link.dll";

/// Указатели на экспорты DLL: сырые fn-указатели — `Copy`,
/// их безопасно двигать в `spawn_blocking`.
#[derive(Clone, Copy)]
pub struct HnetLink {
	init: unsafe extern "C" fn(*mut c_char, i32) -> i32,
	announce: unsafe extern "C" fn(*const c_char, usize, *mut c_char, i32) -> i64,
	delete: unsafe extern "C" fn(i64, *mut c_char, i32) -> i32,
	find: unsafe extern "C" fn(*const c_char, usize, *mut c_char, i32) -> i32,
}

impl HnetLink {
	/// init: загрузить токен из `vk.token`.
	pub async fn init(&self) -> Result<(), String> {
		let f = self.init;
		blocking("init", move || {
			let mut buf = [0i8; 512];
			// SAFETY: DLL соблюдает C-контракт; buf — наш локальный.
			let rc = unsafe { f(buf.as_mut_ptr(), buf.len() as i32) };
			if rc == 0 {
				Ok(())
			} else {
				Err(text_at(&buf))
			}
		})
		.await
	}

	/// announce: отправить сообщение, вернуть id сообщения.
	pub async fn announce(&self, text: &str) -> Result<i64, String> {
		let f = self.announce;
		let text = text.to_owned();
		blocking("announce", move || {
			let mut buf = [0i8; 512];
			// SAFETY: text жив до конца вызова; buf — наш локальный.
			let id = unsafe { f(text.as_ptr().cast(), text.len(), buf.as_mut_ptr(), buf.len() as i32) };
			if id > 0 {
				Ok(id)
			} else {
				Err(text_at(&buf))
			}
		})
		.await
	}

	/// delete: удалить сообщение из чата.
	pub async fn delete(&self, message_id: i64) -> Result<(), String> {
		let f = self.delete;
		blocking("delete", move || {
			let mut buf = [0i8; 512];
			// SAFETY: buf — наш локальный, C-контракт DLL соблюдён.
			let rc = unsafe { f(message_id, buf.as_mut_ptr(), buf.len() as i32) };
			if rc == 0 {
				Ok(())
			} else {
				Err(text_at(&buf))
			}
		})
		.await
	}

	/// find: первое сообщение, начинающееся с `prefix` (`None` — не найдено).
	pub async fn find(&self, prefix: &str) -> Result<Option<String>, String> {
		let f = self.find;
		let prefix = prefix.to_owned();
		blocking("find", move || {
			let mut buf = [0i8; 1024];
			// SAFETY: prefix жив до конца вызова; buf — наш локальный.
			let len = unsafe { f(prefix.as_ptr().cast(), prefix.len(), buf.as_mut_ptr(), buf.len() as i32) };
			match len {
				n if n > 0 => {
					if n as usize + 1 > buf.len() {
						warn!("find: сообщение длиннее буфера ({} байт) — текст усечён", n);
					}
					Ok(Some(text_at(&buf)))
				}
				0 => Ok(None),
				_ => Err(text_at(&buf)),
			}
		})
		.await
	}
}

/// Ищет DLL строго рядом с .exe и загружает её.
/// Возвращает экспорты + саму `Library` (она должна жить всё время работы).
pub fn load_link() -> Result<(HnetLink, Library), String> {
	let path = exe_dir()?.join(DLL_NAME);
	if !path.is_file() {
		return Err(format!("`{DLL_NAME}` не найдена — положи её рядом с hnet.exe"));
	}

	// SAFETY: DLL загружается один раз; указатели валидны, пока жив `lib`.
	let lib = unsafe { Library::new(&path) }
		.map_err(|e| format!("не удалось загрузить `{}`: {e}", path.display()))?;

	let link = HnetLink {
		init: sym(&lib, b"init\0")?,
		announce: sym(&lib, b"announce\0")?,
		delete: sym(&lib, b"delete\0")?,
		find: sym(&lib, b"find\0")?,
	};
	Ok((link, lib))
}

/// Забирает экспорт DLL по имени.
fn sym<T: Copy>(lib: &Library, name: &[u8]) -> Result<T, String> {
	// SAFETY: `name` — NUL-терминированное имя экспорта; `T` — сигнатура из C-контракта.
	unsafe { lib.get::<T>(name) }
		.map(|s| *s)
		.map_err(|e| format!("в DLL нет экспорта `{}`: {e}", String::from_utf8_lossy(name)))
}

/// NUL-терминированный текст из буфера DLL (пустая строка, если буфер пуст).
fn text_at(buf: &[i8]) -> String {
	// SAFETY: DLL пишет NUL-терминацию при cap >= 1; буфер инициализирован нулями.
	let ptr = buf.as_ptr() as *const c_char;
	unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned()
}

/// Запускает блокирующее замыкание в отдельном потоке (вызовы DLL блокируют).
async fn blocking<T, F>(name: &str, f: F) -> Result<T, String>
where
	F: FnOnce() -> Result<T, String> + Send + 'static,
	T: Send + 'static,
{
	tokio::task::spawn_blocking(f)
		.await
		.map_err(|e| format!("{name}: задача не завершилась: {e}"))?
}