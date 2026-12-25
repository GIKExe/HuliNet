// https://www.wintun.net/
// https://github.com/wireguard/wintun

use std::{error::Error, ffi::c_void, io, net::Ipv4Addr, ptr, slice};

use libloading::Library;
use windows_sys::Win32::{Foundation::{ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR}, NetworkManagement::IpHelper::{CreateUnicastIpAddressEntry, InitializeUnicastIpAddressEntry}, Networking::WinSock::{AF_INET, IpDadStatePreferred}};

use crate::utils::sym;


const LIB_PATH: &str = "wintun.dll";
const ERROR_NO_MORE_ITEMS: i32 = 259;

// d2f80de3-38f8-4e8c-80c8-4ad666599337
const ADAPTER_GUID: GUID = GUID {
	data1: 0xd2f8_0de3,
	data2: 0x38f8,
	data3: 0x4e8c,
	data4: [0x80, 0xc8, 0x4a, 0xd6, 0x66, 0x59, 0x93, 0x37],
};

fn to_wide(s: &str) -> Vec<u16> {
	s.encode_utf16().chain(std::iter::once(0)).collect()
}

type AdapterHandle = *mut c_void;
type SessionHandle = *mut c_void;
type EventHandle = *mut c_void;

#[link(name = "kernel32")]
unsafe extern "system" {
	fn WaitForSingleObject(handle: EventHandle, milliseconds: u32) -> u32;
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct GUID {
	pub data1: u32,
	pub data2: u16,
	pub data3: u16,
	pub data4: [u8; 8],
}

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LUID(pub u64);


struct AdapterABI {
	lib: Library,

	// WintunCreateAdapter
	create_adapter: unsafe extern "system" fn(
		name: *const u16,
		desc: *const u16,
		guid: *const GUID
	) -> AdapterHandle,

	// WintunGetAdapterLUID
	get_adapter_luid: unsafe extern "system" fn(
		handle: AdapterHandle,
		luid: *mut LUID
	),

	// WintunStartSession
	start_session: unsafe extern "system" fn(
		handle: AdapterHandle,
		capacity: u64
	) -> SessionHandle,

	// WintunGetReadWaitEvent
	get_read_wait_event: unsafe extern "system" fn(
		handle: SessionHandle, 
	) -> EventHandle,

	// WintunReceivePacket
	recive_packet: unsafe extern "system" fn(
		handle: SessionHandle,
		packet_size: *mut u32,
	) -> *mut u8,

	// WintunReleaseReceivePacket
	release_receive_packet: unsafe extern "system" fn(
		handle: SessionHandle,
		packet: *const u8,
	),

	// WintunAllocateSendPacket
	allocate_send_packet: unsafe extern "system" fn(
		handle: SessionHandle,
		packet_size: u16,
	) -> *mut u8,

	// WintunSendPacket
	send_packet: unsafe extern "system" fn(
		handle: SessionHandle,
		packet: *const u8,
	),
}

impl AdapterABI {
	fn load(path: &str) -> Result<Self, Box<dyn Error>> {
		let Ok(lib) = (unsafe {Library::new(path)}) else {
			return Err("Библиотека не найдена".into());
		};
		let adapter_abi = AdapterABI {
			// работа с адаптером
			create_adapter: sym(&lib, "WintunCreateAdapter")?,
			get_adapter_luid: sym(&lib, "WintunGetAdapterLUID")?,
			start_session: sym(&lib, "WintunStartSession")?,

			// для получения пакетов
			get_read_wait_event: sym(&lib, "WintunGetReadWaitEvent")?,
			recive_packet: sym(&lib, "WintunReceivePacket")?,
			release_receive_packet: sym(&lib, "WintunReleaseReceivePacket")?,

			// для отправки пакетов
			allocate_send_packet: sym(&lib, "WintunAllocateSendPacket")?,
			send_packet: sym(&lib, "WintunSendPacket")?,

			lib
		};
		Ok(adapter_abi)
	}
}

pub struct Adapter {
	abi: AdapterABI,
	adapter_handle: Option<AdapterHandle>,
	session_handle: Option<SessionHandle>,
}

impl Adapter {
	pub fn new(name: &str, ip: Ipv4Addr, prefix_len: u8) -> Result<Self, Box<dyn Error>> {
		let abi = AdapterABI::load(LIB_PATH)?;
		let mut adapter = Self { abi, adapter_handle: None, session_handle: None };
		adapter.create_adapter(name, Some("The wintun adapter"), Some(ADAPTER_GUID))?;
		adapter.start_session(0x400000)?;
		adapter.set_adapter_ipv4(ip, prefix_len)?;
		Ok(adapter)
	}

	fn create_adapter(&mut self, name: &str, desc: Option<&str>, guid: Option<GUID>) -> Result<(), Box<dyn Error>>{
		let name = to_wide(name);

		let desc = desc.map(to_wide);
		let desc_ptr = desc.as_deref().map_or(ptr::null(), <[u16]>::as_ptr);

		let guid = guid.as_ref().map_or(ptr::null(), ptr::from_ref);

		let result = unsafe {
			(self.abi.create_adapter)(name.as_ptr(), desc_ptr, guid)
		};
		if result.is_null() {
			return Err(io::Error::last_os_error().into());
		}
		self.adapter_handle = Some(result);
		Ok(())
	}

	fn start_session(&mut self, capacity: u64) -> Result<(), Box<dyn Error>> {
		let handle = self.adapter_handle.ok_or("adapter_handle не определён")?;
		if capacity < 0x20000 || capacity > 0x4000000 {
			return Err("объём кольцевого буфера (capacity) должен быть от 0x20000 до 0x4000000".into());
		}
		let result = unsafe {
			(self.abi.start_session)(handle, capacity)
		};
		if result.is_null() {
			return Err(io::Error::last_os_error().into());
		}
		self.session_handle = Some(result);
		Ok(())
	}

	fn get_adapter_luid(&self) -> Result<u64, Box<dyn Error>> {
		let handle = self.adapter_handle.ok_or("adapter_handle не определён")?;
		let mut luid = LUID::default();

		unsafe {
			(self.abi.get_adapter_luid)(handle, &mut luid)
		};

		if luid.0 == 0 {
			return Err("Не удалось получить Luid".into());
		}

		Ok(luid.0)
	}

	fn get_read_wait_event(&self) -> Result<EventHandle, Box<dyn Error>> {
		let handle= self.session_handle.ok_or("session_handle не определён")?;
		let result = unsafe {
			(self.abi.get_read_wait_event)(handle)
		};
		if result.is_null() {
			return Err(io::Error::last_os_error().into());
		};
		Ok(result) 
	}

	pub fn recv(&self) -> Result<Vec<u8>, Box<dyn Error>> {
		let handle = self.session_handle.ok_or("session_handle не определён")?;
		let wait_event = self.get_read_wait_event()?;
		loop {
			let mut packet_size = 0u32;
			let ptr = unsafe {
				(self.abi.recive_packet)(handle, &mut packet_size)
			};

			if !ptr.is_null() {
				let data = unsafe {
					slice::from_raw_parts(ptr, packet_size as usize).to_vec()
				};
				unsafe {
					(self.abi.release_receive_packet)(handle, ptr)
				};
				return Ok(data);
			}

			let err = io::Error::last_os_error();
			if err.raw_os_error() != Some(ERROR_NO_MORE_ITEMS) {
				return Err(err.into());
			}
			unsafe { WaitForSingleObject(wait_event, u32::MAX) };
		}
	}

	pub fn send(&self, data: Vec<u8>) -> Result<(), Box<dyn Error>> {
		let handle = self.session_handle.ok_or("session_handle не определён")?;
		let size = data.len();
		if size > u16::MAX.into() {
			return Err("Слишком большой пакет".into());
		}
		let ptr = unsafe {
			(self.abi.allocate_send_packet)(handle, size as u16)
		};
		if ptr.is_null() {
			return Err(io::Error::last_os_error().into());
		}
		unsafe {
			ptr::copy_nonoverlapping(data.as_ptr(), ptr, size);
		}
		unsafe {
			(self.abi.send_packet)(handle, ptr)
		};
		Ok(())
	}

	fn set_adapter_ipv4(&self, ip: Ipv4Addr, prefix_len: u8) -> Result<(), Box<dyn Error>> {
		let luid = self.get_adapter_luid()?;
		unsafe {
			let mut row = std::mem::zeroed();
			InitializeUnicastIpAddressEntry(&mut row);

			row.InterfaceLuid.Value = luid;
			row.Address.Ipv4.sin_family = AF_INET;
			row.Address.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
			row.OnLinkPrefixLength = prefix_len;
			row.DadState = IpDadStatePreferred;

			let status = CreateUnicastIpAddressEntry(&row);
			// проверку на ERROR_OBJECT_ALREADY_EXISTS
			if status != NO_ERROR {
				return Err(io::Error::from_raw_os_error(status as i32).into());
			}
		}
		Ok(())
	}
}