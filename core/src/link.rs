use std::{error::Error, ffi::c_ulonglong};

use libloading::Library;

use crate::utils::sym;

const LIB_PATH: &str = "hnet.dll";


#[derive(Clone, Copy)]
pub struct Link {
	add: unsafe extern "C" fn(c_ulonglong, c_ulonglong) -> c_ulonglong,
}

impl Link {
	pub fn add(&self, a: u64, b: u64) -> Result<u64, Box<dyn Error>> {
		let f = self.add;
		unsafe { Ok(f(a, b)) }
	}
}

pub fn load_lib() -> Result<(Link, Library), String> {
	let Ok(lib) = (unsafe {Library::new(LIB_PATH)}) else {
		return Err("Библиотека не найдена".into());
	};
	let link = Link {
		add: sym(&lib, b"add\0")?,
	};
	Ok((link, lib))
}