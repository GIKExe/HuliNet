use std::ffi::c_void;
use std::io;
use std::iter;
use std::net::Ipv4Addr;
use std::ptr;
use std::sync::Arc;

use libloading::Library;

use crate::utils::{near_exe, sym};

const DLL_PATH: &str = "wintun.dll";
// ёмкость кольца: степень двойки от 128 КиБ до 64 МиБ
const RING_CAPACITY: u32 = 0x10_0000; // 1 МиБ
// максимальный размер IP-пакета (WINTUN_MAX_IP_PACKET_SIZE)
const MAX_IP_PACKET: usize = 0xFFFF;
// ошибка «буфер приёма пуст» — не фатальна, нужно ждать событие и повторить
const ERROR_NO_MORE_ITEMS: u32 = 259;
// INFINITE для WaitForSingleObject
const INFINITE: u32 = 0xFFFF_FFFF;

// GUID адаптера (d91a88f4-3732-4fc4-b721-7b6e334061b6): фиксированный,
// чтобы адаптер сохранял один и тот же идентификатор при пересоздании.
// Раскладка как в C-структуре GUID из guiddef.h
#[repr(C)]
struct Guid {
	data1: u32,
	data2: u16,
	data3: u16,
	data4: [u8; 8],
}

const ADAPTER_GUID: Guid = Guid {
	data1: 0xd91a_88f4,
	data2: 0x3732,
	data3: 0x4fc4,
	data4: [0xb7, 0x21, 0x7b, 0x6e, 0x33, 0x40, 0x61, 0xb6],
};

#[link(name = "kernel32")]
unsafe extern "system" {
	fn WaitForSingleObject(handle: *mut c_void, ms: u32) -> u32;
	fn FormatMessageA(
		flags: u32,
		source: *const c_void,
		message_id: u32,
		language_id: u32,
		buffer: *mut u8,
		buffer_size: u32,
		arguments: *const c_void,
	) -> u32;
}

// экспорты iphlpapi.dll для управления IP-адресами интерфейсов
#[link(name = "iphlpapi")]
unsafe extern "system" {
	// возвращает VOID: заполняет запись значениями по умолчанию
	fn InitializeUnicastIpAddressEntry(row: *mut MibUnicastIpRow);
	fn CreateUnicastIpAddressEntry(row: *const MibUnicastIpRow) -> u32;
	fn DeleteUnicastIpAddressEntry(row: *const MibUnicastIpRow) -> u32;
	fn GetUnicastIpAddressTable(
		address_family: u32,
		table: *mut *mut MibUnicastIpTable,
	) -> u32;
	fn FreeMibTable(mem: *mut c_void);
}

const AF_INET: u32 = 2;
// текст системной ошибки по её коду
fn error_text(code: u32) -> String {
	let mut buf = [0u8; 512];
	let n = unsafe {
		FormatMessageA(
			0x0000_0100 | 0x0000_1000, // FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_ERRORS
			ptr::null(),
			code,
			0,
			buf.as_mut_ptr(),
			buf.len() as u32,
			ptr::null(),
		)
	};
	if n == 0 {
		return format!("код {code}");
	}
	let text = String::from_utf8_lossy(&buf[..n as usize]).trim().to_string();
	format!("{text} (код {code})")
}

// ---- структуры из ipexport.h/netioapi.h (x64-раскладка) ----

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrIn {
	sin_family: u16,
	sin_port: u16,
	// адрес в сетевом порядке байт
	sin_addr: u32,
	sin_zero: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SockAddrIn6 {
	sin_family: u16,
	sin_port: u16,
	sin_flowinfo: u32,
	sin_addr: [u8; 16],
	sin_scope_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
union SockAddrInet {
	si_family: u16,
	ipv4: SockAddrIn,
	ipv6: SockAddrIn6,
}

// NET_LUID — объединение битовых полей и ULONG64; эквивалентно u64
#[repr(C)]
#[derive(Clone, Copy)]
struct NetLuid {
	value: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MibUnicastIpRow {
	address: SockAddrInet,
	interface_luid: NetLuid,
	interface_index: u32,
	prefix_origin: i32,
	suffix_origin: i32,
	valid_lifetime: u32,
	preferred_lifetime: u32,
	on_link_prefix_length: u8,
	skip_as_source: u8,
	dad_state: i32,
	scope_id: u32,
	creation_time_stamp: i64,
}

// переменная-таблица: после числа записей идут записи MibUnicastIpRow.
// в C структура выравнивается по 8 (у записи MibUnicastIpRow есть ULONG64),
// поэтому записи начинаются со смещения 8, а не 4 — добавляем выравнивающую прокладку
#[repr(C)]
struct MibUnicastIpTable {
	num_entries: u32,
	_reserved: u32,
}

// проверки раскладки против C-заголовков (netioapi.h)
const _: () = assert!(std::mem::size_of::<MibUnicastIpRow>() == 80);
const _: () = assert!(std::mem::align_of::<MibUnicastIpRow>() == 8);
const _: () = assert!(std::mem::offset_of!(MibUnicastIpRow, interface_luid) == 32);
const _: () = assert!(std::mem::offset_of!(MibUnicastIpRow, interface_index) == 40);
const _: () = assert!(std::mem::offset_of!(MibUnicastIpRow, on_link_prefix_length) == 60);
const _: () = assert!(std::mem::offset_of!(MibUnicastIpRow, dad_state) == 64);
const _: () = assert!(std::mem::offset_of!(MibUnicastIpRow, scope_id) == 68);
const _: () = assert!(std::mem::offset_of!(MibUnicastIpRow, creation_time_stamp) == 72);
const _: () = assert!(std::mem::size_of::<MibUnicastIpTable>() == 8);

// ---- обёртка над wintun.dll ----

type Adapter = *mut c_void;
type Session = *mut c_void;

// экспорты wintun.dll (API из api/wintun.h проекта WireGuard Wintun)
struct WintunAbi {
	// поле lib удерживает загруженную DLL
	#[allow(dead_code)]
	lib: Library,
	open_adapter: unsafe extern "system" fn(*const u16) -> Adapter,
	create_adapter: unsafe extern "system" fn(*const u16, *const u16, *const Guid) -> Adapter,
	close_adapter: unsafe extern "system" fn(Adapter),
	get_adapter_luid: unsafe extern "system" fn(Adapter, *mut NetLuid),
	start_session: unsafe extern "system" fn(Adapter, u32) -> Session,
	end_session: unsafe extern "system" fn(Session),
	get_read_wait_event: unsafe extern "system" fn(Session) -> *mut c_void,
	receive_packet: unsafe extern "system" fn(Session, *mut u32) -> *mut u8,
	release_receive_packet: unsafe extern "system" fn(Session, *const u8),
	allocate_send_packet: unsafe extern "system" fn(Session, u32) -> *mut u8,
	send_packet: unsafe extern "system" fn(Session, *const u8),
}

// Общее состояние адаптера: используется из двух потоков — один читает
// кольцо (приём), другой пишет (отправка). Функции wintun потокобезопасны
struct Inner {
	abi: WintunAbi,
	adapter: Adapter,
	session: Session,
}
unsafe impl Send for Inner {}
unsafe impl Sync for Inner {}

// Устройство можно клонировать: клоны указывают на один адаптер,
// сессия закрывается при удалении последнего клона
#[derive(Clone)]
pub struct Device {
	inner: Arc<Inner>,
}

impl Device {
	// Открывает существующий адаптер или создаёт новый,
	// назначает IPv4-адрес и запускает сессию
	pub fn new(name: &str, ipv4: Ipv4Addr, prefix: u8) -> Result<Self, String> {
		let lib = unsafe { Library::new(near_exe(DLL_PATH)) }
			.map_err(|e| format!("не удалось загрузить {DLL_PATH}: {e}"))?;
		let abi = WintunAbi {
			open_adapter: sym(&lib, "WintunOpenAdapter")?,
			create_adapter: sym(&lib, "WintunCreateAdapter")?,
			close_adapter: sym(&lib, "WintunCloseAdapter")?,
			get_adapter_luid: sym(&lib, "WintunGetAdapterLUID")?,
			start_session: sym(&lib, "WintunStartSession")?,
			end_session: sym(&lib, "WintunEndSession")?,
			get_read_wait_event: sym(&lib, "WintunGetReadWaitEvent")?,
			receive_packet: sym(&lib, "WintunReceivePacket")?,
			release_receive_packet: sym(&lib, "WintunReleaseReceivePacket")?,
			allocate_send_packet: sym(&lib, "WintunAllocateSendPacket")?,
			send_packet: sym(&lib, "WintunSendPacket")?,
			lib,
		};

		let wide: Vec<u16> = name.encode_utf16().chain(iter::once(0)).collect();
		let mut adapter = unsafe { (abi.open_adapter)(wide.as_ptr()) };
		// если адаптера с таким именем нет — создаём
		if adapter.is_null() {
			adapter = unsafe { (abi.create_adapter)(wide.as_ptr(), wide.as_ptr(), &ADAPTER_GUID) };
			if adapter.is_null() {
				return Err(format!("WintunCreateAdapter: {}", error_text(io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32)));
			}
		}

		let mut luid = NetLuid { value: 0 };
		unsafe { (abi.get_adapter_luid)(adapter, &mut luid) };
		if let Err(e) = set_ipv4(luid, ipv4, prefix) {
			unsafe { (abi.close_adapter)(adapter) };
			return Err(e);
		}

		let session = unsafe { (abi.start_session)(adapter, RING_CAPACITY) };
		if session.is_null() {
			unsafe { (abi.close_adapter)(adapter) };
			return Err(format!("WintunStartSession: {}", error_text(io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32)));
		}

		Ok(Self {
			inner: Arc::new(Inner { abi, adapter, session }),
		})
	}

	// Читает следующий IP-пакет из кольца (блокируется до прихода пакета)
	pub fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
		let inner = &self.inner;
		let event = unsafe { (inner.abi.get_read_wait_event)(inner.session) };
		loop {
			let mut size = 0u32;
			let packet = unsafe { (inner.abi.receive_packet)(inner.session, &mut size) };
			if !packet.is_null() {
				let n = (size as usize).min(buf.len());
				unsafe {
					ptr::copy_nonoverlapping(packet, buf.as_mut_ptr(), n);
					(inner.abi.release_receive_packet)(inner.session, packet);
				}
				return Ok(n);
			}
			let err = io::Error::last_os_error();
			// буфер пуст — ждём события прихода данных и пробуем снова
			if err.raw_os_error() == Some(ERROR_NO_MORE_ITEMS as i32) {
				unsafe { WaitForSingleObject(event, INFINITE) };
				continue;
			}
			return Err(err);
		}
	}

	// Записывает IP-пакет в отправное кольцо адаптера —
	// Windows доставит его локальному получателю по адресу назначения.
	// Место резервируется в кольце (WintunAllocateSendPacket), пакет
	// копируется в него и отправляется (WintunSendPacket)
	pub fn send(&self, packet: &[u8]) -> io::Result<()> {
		if packet.is_empty() || packet.len() > MAX_IP_PACKET {
			return Err(io::Error::new(io::ErrorKind::InvalidInput, "некорректный размер пакета"));
		}
		let inner = &self.inner;
		let slot =
			unsafe { (inner.abi.allocate_send_packet)(inner.session, packet.len() as u32) };
		if slot.is_null() {
			return Err(io::Error::last_os_error());
		}
		unsafe {
			ptr::copy_nonoverlapping(packet.as_ptr(), slot, packet.len());
			(inner.abi.send_packet)(inner.session, slot);
		}
		Ok(())
	}
}

// Адаптер освобождается при удалении последнего клона устройства
impl Drop for Inner {
	fn drop(&mut self) {
		unsafe {
			(self.abi.end_session)(self.session);
			(self.abi.close_adapter)(self.adapter);
		}
	}
}

// Назначает интерфейсу IPv4-адрес через iphlpapi (требует прав администратора):
// сначала удаляет все его текущие адреса, затем создаёт новый
fn set_ipv4(luid: NetLuid, ipv4: Ipv4Addr, prefix: u8) -> Result<(), String> {
	// удаляем существующие адреса этого интерфейса
	unsafe {
		let mut table: *mut MibUnicastIpTable = ptr::null_mut();
		if GetUnicastIpAddressTable(AF_INET, &mut table) == 0 && !table.is_null() {
			// таблица — переменная-массив: копируем записи до удаления
			let rows: Vec<MibUnicastIpRow> = {
				let t = &*table;
				let start = ptr::from_ref(t).cast::<u8>().add(size_of::<MibUnicastIpTable>());
				std::slice::from_raw_parts(start.cast(), t.num_entries as usize).to_vec()
			};
			for row in &rows {
				if row.interface_luid.value == luid.value {
					DeleteUnicastIpAddressEntry(row);
				}
			}
			FreeMibTable(table.cast());
		}
	}

	let mut row = MibUnicastIpRow {
		address: SockAddrInet { si_family: 0 },
		interface_luid: NetLuid { value: 0 },
		interface_index: 0,
		prefix_origin: 0,
		suffix_origin: 0,
		valid_lifetime: 0,
		preferred_lifetime: 0,
		on_link_prefix_length: 0,
		skip_as_source: 0,
		dad_state: 0,
		scope_id: 0,
		creation_time_stamp: 0,
	};
	// заполняет поля значениями по умолчанию (сроки жизни и т.п.)
	unsafe { InitializeUnicastIpAddressEntry(&mut row) };
	// только после инициализации ставим свои значения
	row.address = SockAddrInet {
		ipv4: SockAddrIn {
			sin_family: AF_INET as u16,
			sin_port: 0,
			sin_addr: u32::from(ipv4).to_be(),
			sin_zero: [0; 8],
		},
	};
	row.interface_luid = luid;
	row.on_link_prefix_length = prefix;
	let status = unsafe { CreateUnicastIpAddressEntry(&row) };
	if status != 0 {
		return Err(format!("CreateUnicastIpAddressEntry: {}", error_text(status)));
	}
	Ok(())
}