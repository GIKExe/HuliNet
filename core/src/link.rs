use std::{error::Error, ffi::{CString, c_char}};

use libloading::Library;

use crate::utils::{near_exe, sym};

#[cfg(windows)]
const LIB_PATH: &str = "hnet.dll";
#[cfg(unix)]
const LIB_PATH: &str = "libhnet.so";
const BUFFER_SIZE: usize = 512;

// поле lib удерживает загруженную DLL
#[allow(dead_code)]
struct LinkABI {
	lib: Library,
	send: unsafe extern "C" fn(text: *const c_char, buf: *mut c_char, len: i32) -> i64,
	find: unsafe extern "C" fn(text: *const c_char, buf: *mut c_char, len: i32) -> i32,
	delete: unsafe extern "C" fn(id: i64, buf: *mut c_char, len: i32) -> i32
}

impl LinkABI {
	fn load(path: &std::path::Path) -> Result<Self, Box<dyn Error>> {
		let Ok(lib) = (unsafe {Library::new(path)}) else {
			return Err(format!("Библиотека {LIB_PATH} не найдена").into());
		};
		let link_abi = LinkABI {
			send: sym(&lib, "hnet_send")?,
			find: sym(&lib, "hnet_find")?,
			delete: sym(&lib, "hnet_delete")?,
			lib
		};
		Ok(link_abi)
	}
}

pub struct Link {
	abi: LinkABI,
	buf: [i8; BUFFER_SIZE],
}

impl Link {
	pub fn new() -> Result<Self, Box<dyn Error>> {
		let abi = LinkABI::load(&near_exe(LIB_PATH))?;
		Ok(Self { abi, buf: [0; BUFFER_SIZE] })
	}

	pub fn send(&mut self, text: &str) -> Result<i64, Box<dyn Error>> {
		self.buf[0] = 0;
		let text = CString::new(text)?;
		let result = unsafe {
			(self.abi.send)(text.as_ptr(), self.buf.as_mut_ptr(), BUFFER_SIZE as i32)
		};
		if result < 0 {
			return Err(self.read_buf().into());
		}
		Ok(result)
	}

	pub fn delete(&mut self, id: i64) -> Result<(), Box<dyn Error>> {
		// обнуляем: если DLL вернёт ошибку без текста, не прочтём старый
		self.buf[0] = 0;
		let result = unsafe {
			(self.abi.delete)(id, self.buf.as_mut_ptr(), BUFFER_SIZE as i32)
		};
		if result < 0 {
			return Err(self.read_buf().into());
		}
		Ok(())
	}

	pub fn find(&mut self, text: &str) -> Result<Option<String>, Box<dyn Error>> {
		let text = CString::new(text)?;
		self.buf[0] = 0;
		let result = unsafe {
			(self.abi.find)(text.as_ptr(), self.buf.as_mut_ptr(), BUFFER_SIZE as i32)
		};
		match result {
			-1 => Err(self.read_buf().into()),
			1 => Ok(Some(self.read_buf().into())),
			_ => Ok(None)
		}
	}

	fn read_buf(&self) -> String {
		let bytes = self.buf
			.into_iter()
			.take_while(|&b| b != 0)
			.map(|b| b as u8)
			.collect();

		String::from_utf8_lossy_owned(bytes)
	}
}