use std::{error::Error, ffi::{CStr, CString, c_char}, str::FromStr};

use libloading::Library;

use crate::utils::sym;

const LIB_PATH: &str = "hnet.dll";
const BUFFER_SIZE: usize = 512;

struct LinkABI {
	lib: Library,
	send: unsafe extern "C" fn(text: *const c_char, buf: *mut c_char, len: i32) -> i64,
	find: unsafe extern "C" fn(text: *const c_char, buf: *mut c_char, len: i32) -> i32,
	delete: unsafe extern "C" fn(id: i64, buf: *mut c_char, len: i32) -> i32
}

impl LinkABI {
	fn load(path: &str) -> Result<Self, Box<dyn Error>> {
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
		let abi = LinkABI::load(LIB_PATH)?;
		Ok(Self { abi, buf: [0; BUFFER_SIZE] })
	}

	pub fn send(&mut self, text: &str) -> Result<i64, Box<dyn Error>> {
		self.buf[0] = 0;
		let text = CString::new(text)?;
		let result = unsafe {
			(self.abi.send)(text.as_ptr(), self.buf.as_mut_ptr(), BUFFER_SIZE as i32)
		};
		if result < 0 {
			return Err(self.read_error().into());
		}
		Ok(result)
	}

	pub fn delete(&mut self, id: i64) -> Result<(), Box<dyn Error>> {
		let result = unsafe {
			(self.abi.delete)(id, self.buf.as_mut_ptr(), BUFFER_SIZE as i32)
		};
		if result < 0 {
			return Err(self.read_error().into());
		}
		Ok(())
	}

	fn read_error(&self) -> String {
		let bytes = self.buf
			.into_iter()
			.take_while(|&b| b != 0)
			.map(|b| b as u8)
			.collect();

		String::from_utf8_lossy_owned(bytes)
	}
}