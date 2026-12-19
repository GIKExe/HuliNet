// https://www.wintun.net/
// https://github.com/wireguard/wintun

use std::{error::Error, ffi::c_void, io, ptr};

use libloading::Library;

use crate::utils::sym;


const LIB_PATH: &str = "wintun.dll";

// Базовые типы Windows
type WCHAR = u16;
type DWORD = u32;
type BOOL = i32;
type BYTE = u8;
type HANDLE = isize;

// Структуры (упрощенные определения)
#[repr(C)]
struct GUID {
	Data1: u32,
	Data2: u16,
	Data3: u16,
	Data4: [u8; 8],
}

#[repr(C)]
struct NET_LUID {
	Value: u64,
}

// Типы хендлов Wintun
type WINTUN_ADAPTER_HANDLE = *mut c_void;
type WINTUN_SESSION_HANDLE = *mut c_void;

// Типы функций Wintun
type WintunCreateAdapterFn = unsafe extern "system" fn(
	Name: *const WCHAR,
	Type: *const WCHAR,
	Guid: *const GUID,
) -> WINTUN_ADAPTER_HANDLE;

type WintunOpenAdapterFn = unsafe extern "system" fn(
	Name: *const WCHAR,
) -> WINTUN_ADAPTER_HANDLE;

type WintunCloseAdapterFn = unsafe extern "system" fn(
	Adapter: WINTUN_ADAPTER_HANDLE,
);

type WintunDeleteAdapterFn = unsafe extern "system" fn(
	Adapter: WINTUN_ADAPTER_HANDLE,
	Force: BOOL,
) -> DWORD;

type WintunGetAdapterIndexFn = unsafe extern "system" fn(
	Adapter: WINTUN_ADAPTER_HANDLE,
) -> DWORD;

type WintunStartSessionFn = unsafe extern "system" fn(
	Adapter: WINTUN_ADAPTER_HANDLE,
	Capacity: DWORD,
) -> WINTUN_SESSION_HANDLE;

type WintunEndSessionFn = unsafe extern "system" fn(
	Session: WINTUN_SESSION_HANDLE,
);

type WintunGetReadWaitEventFn = unsafe extern "system" fn(
	Session: WINTUN_SESSION_HANDLE,
) -> HANDLE;

type WintunReceivePacketFn = unsafe extern "system" fn(
	Session: WINTUN_SESSION_HANDLE,
	Size: *mut DWORD,
) -> *const BYTE;

type WintunReleaseReceivePacketFn = unsafe extern "system" fn(
	Session: WINTUN_SESSION_HANDLE,
	Packet: *const BYTE,
);

type WintunAllocateSendPacketFn = unsafe extern "system" fn(
	Session: WINTUN_SESSION_HANDLE,
	Size: DWORD,
) -> *mut BYTE;

type WintunSendPacketFn = unsafe extern "system" fn(
	Session: WINTUN_SESSION_HANDLE,
	Packet: *const BYTE,
) -> DWORD;

type WintunGetAdapterLUIDFn = unsafe extern "system" fn(
	Adapter: WINTUN_ADAPTER_HANDLE,
	Luid: *mut NET_LUID,
);

struct AdapterABI {
	lib: Library,
	create_adapter: WintunCreateAdapterFn,
	open_adapter: WintunOpenAdapterFn,
	close_adapter: WintunCloseAdapterFn,
	start_session: WintunStartSessionFn,
	end_session: WintunEndSessionFn,
	get_read_wait_event: WintunGetReadWaitEventFn,
	receive_packet: WintunReceivePacketFn,
	release_receive_packet: WintunReleaseReceivePacketFn,
	allocate_send_packet: WintunAllocateSendPacketFn,
	send_packet: WintunSendPacketFn,
}

impl AdapterABI {
	fn load(path: &str) -> Result<Self, Box<dyn Error>> {
		let Ok(lib) = (unsafe {Library::new(path)}) else {
			return Err("Библиотека не найдена".into());
		};
		let adapter_abi = AdapterABI {
			create_adapter: sym(&lib, b"WintunCreateAdapter\0")?,
			open_adapter: sym(&lib, b"WintunOpenAdapter\0")?,
			close_adapter: sym(&lib, b"WintunCloseAdapter\0")?,
			start_session: sym(&lib, b"WintunStartSession\0")?,
			end_session: sym(&lib, b"WintunEndSession\0")?,
			get_read_wait_event: sym(&lib, b"WintunGetReadWaitEvent\0")?,
			receive_packet: sym(&lib, b"WintunReceivePacket\0")?,
			release_receive_packet: sym(&lib, b"WintunReleaseReceivePacket\0")?,
			allocate_send_packet: sym(&lib, b"WintunAllocateSendPacket\0")?,
			send_packet: sym(&lib, b"WintunSendPacket\0")?,
			lib
		};
		Ok(adapter_abi)
	}

	fn create_adapter(&self, name: &str, desc: &str, guid: Option<&GUID>)
		-> Result<WINTUN_ADAPTER_HANDLE, String> {
		let result = unsafe {
			(self.create_adapter)(to_wide(name).as_ptr(), to_wide(desc).as_ptr(), guid.unwrap())
		};
		if result.is_null() {
			Err(io::Error::last_os_error().to_string())
		} else {
			Ok(result)
		}
	}
}

pub struct Adapter {
	abi: AdapterABI,
}

impl Adapter {
	pub fn new(name: &str) -> Result<Self, Box<dyn Error>> {
		let abi = AdapterABI::load(LIB_PATH)?;

		abi.create_adapter(name, "WinTun Adapter", None)?;
		Ok(Self { abi })
	}
}


fn to_wide(s: &str) -> Vec<u16> {
	s.encode_utf16().chain(std::iter::once(0)).collect()
}