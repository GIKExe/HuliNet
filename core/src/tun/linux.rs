// Туннельный адаптер на Linux: /dev/net/tun. Адрес и поднятие интерфейса —
// через ядровой rtnetlink-сокет, без внешних утилит и зависимостей.
// Требует root (или CAP_NET_ADMIN): создание адаптера и настройка IP.

use std::ffi::{CStr, CString};
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Arc;

// номер команды TUNSETIFF (_IOW('T', 202, struct ifreq));
// в libc такой константы нет — фиксируем значение вручную
const TUNSETIFF: libc::c_ulong = 0x4004_54CA;
// режим IP-адаптера и «без заголовка протокола»: в адаптере сырые
// IP-пакеты, как и в wintun на Windows
const IFF_TUN: libc::c_ushort = 0x0001;
const IFF_NO_PI: libc::c_ushort = 0x1000;
// максимальный размер IP-пакета
const MAX_IP_PACKET: usize = 0xFFFF;
// сообщение об ошибке/подтверждении ядра (linux/netlink.h)
const NLMSG_ERROR: u16 = 2;
// linux/if_addr.h: атрибуты адреса в запросе RTM_NEWADDR
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;

// struct ifreq (linux/if.h): имя интерфейса и флаги; хвост —
// выравнивание до полного размера структуры
#[repr(C)]
struct IfReq {
	name: [libc::c_char; 16],
	flags: libc::c_ushort,
	_pad: [u8; 22],
}

// struct sockaddr_nl (linux/netlink.h)
#[repr(C)]
struct SockAddrNl {
	family: u16,
	pad: u16,
	pid: u32,
	groups: u32,
}

// Отправляем rtnetlink-запрос и ждём подтверждения (NLM_F_ACK)
fn netlink_talk(request: &[u8]) -> io::Result<()> {
	let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE) };
	if fd < 0 {
		return Err(io::Error::last_os_error());
	}
	let result = netlink_exchange(fd, request);
	unsafe { libc::close(fd) };
	result
}

fn netlink_exchange(fd: libc::c_int, request: &[u8]) -> io::Result<()> {
	let addr = SockAddrNl {
		family: libc::AF_NETLINK as u16,
		pad: 0,
		pid: 0,
		groups: 0,
	};
	// привязка с pid = 0: ядро само назначит наш порт
	let rc = unsafe {
		libc::bind(
			fd,
			std::ptr::addr_of!(addr).cast(),
			std::mem::size_of::<SockAddrNl>() as libc::socklen_t,
		)
	};
	if rc != 0 {
		return Err(io::Error::last_os_error());
	}
	let rc = unsafe { libc::send(fd, request.as_ptr().cast(), request.len(), 0) };
	if rc != request.len() as isize {
		return Err(io::Error::last_os_error());
	}
	let mut buf = [0u8; 4096];
	let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
	if n < 0 {
		return Err(io::Error::last_os_error());
	}
	// заголовок ответа: тип на байтах 4..6, код ошибки — в теле (16..20)
	if n < 20 || u16::from_ne_bytes([buf[4], buf[5]]) != NLMSG_ERROR {
		return Err(io::Error::other("ядро не подтвердило запрос"));
	}
	let code = i32::from_ne_bytes([buf[16], buf[17], buf[18], buf[19]]);
	if code != 0 {
		return Err(io::Error::from_raw_os_error(-code));
	}
	Ok(())
}

// Поднимаем интерфейс (RTM_NEWLINK с флагом IFF_UP)
fn link_up(index: i32) -> io::Result<()> {
	let mut msg = [0u8; 64];
	// nlmsghdr: длина 16 + 16 (ifinfomsg), тип, запрос с подтверждением
	msg[0..4].copy_from_slice(&32u32.to_ne_bytes());
	msg[4..6].copy_from_slice(&(libc::RTM_NEWLINK as u16).to_ne_bytes());
	msg[6..8].copy_from_slice(&((libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16).to_ne_bytes());
	// ifinfomsg: индекс интерфейса, флаги и маска изменений — IFF_UP
	msg[20..24].copy_from_slice(&index.to_ne_bytes());
	msg[24..28].copy_from_slice(&(libc::IFF_UP as u32).to_ne_bytes());
	msg[28..32].copy_from_slice(&(libc::IFF_UP as u32).to_ne_bytes());
	netlink_talk(&msg)
}

// Назначаем интерфейсу IPv4-адрес (RTM_NEWADDR)
fn addr_add(index: i32, ipv4: Ipv4Addr, prefix: u8) -> io::Result<()> {
	let mut msg = [0u8; 64];
	// nlmsghdr: 16 + 8 (ifaddrmsg) + два атрибута по (4 + 4) = 40 байт
	msg[0..4].copy_from_slice(&40u32.to_ne_bytes());
	msg[4..6].copy_from_slice(&(libc::RTM_NEWADDR as u16).to_ne_bytes());
	msg[6..8].copy_from_slice(&((libc::NLM_F_REQUEST | libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_EXCL) as u16).to_ne_bytes());
	// ifaddrmsg: семейство, префикс, флаги, область (RT_SCOPE_UNIVERSE), индекс
	msg[16] = libc::AF_INET as u8;
	msg[17] = prefix;
	msg[20..24].copy_from_slice(&index.to_ne_bytes());
	// атрибуты IFA_LOCAL и IFA_ADDRESS с одним и тем же адресом
	// (как делает iproute2): внутри открытый struct in_addr —
	// 4 байта адреса в сетевом порядке, без sockaddr_in
	let octets = ipv4.octets();
	for (offset, attr_type) in [(24, IFA_LOCAL), (32, IFA_ADDRESS)] {
		msg[offset..offset + 2].copy_from_slice(&8u16.to_ne_bytes());
		msg[offset + 2..offset + 4].copy_from_slice(&attr_type.to_ne_bytes());
		msg[offset + 4..offset + 8].copy_from_slice(&octets);
	}
	netlink_talk(&msg)
}

// Создаёт TUN-адаптер, назначает адрес и поднимает интерфейс;
// устройство можно клонировать — адаптер исчезает при удалении последнего клона
#[derive(Clone)]
pub struct Device {
	inner: Arc<Inner>,
}

struct Inner {
	// файловый дескриптор адаптера: его закрытие при удалении
	// последнего клона убирает интерфейс из системы
	fd: OwnedFd,
}

impl Device {
	pub fn new(name: &str, ipv4: Ipv4Addr, prefix: u8) -> Result<Self, String> {
		let (fd, actual) = open_tun(name).map_err(|e| format!("не удалось создать TUN-адаптер: {e}"))?;
		let cname = CString::new(actual.as_str()).map_err(|e| e.to_string())?;
		let index = unsafe { libc::if_nametoindex(cname.as_ptr()) };
		if index == 0 {
			return Err(format!("интерфейс {actual} не найден: {}", io::Error::last_os_error()));
		}
		// без прав root (CAP_NET_ADMIN) поднятие и настройка адреса не пройдут
		link_up(index as i32).map_err(|e| format!("не удалось поднять интерфейс {actual}: {e}"))?;
		addr_add(index as i32, ipv4, prefix).map_err(|e| format!("не удалось назначить адрес {ipv4}/{prefix} интерфейсу {actual}: {e}"))?;
		Ok(Self {
			inner: Arc::new(Inner { fd }),
		})
	}

	// Читает следующий IP-пакет с адаптера (блокируется до прихода пакета)
	pub fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
		loop {
			let n = unsafe { libc::read(self.inner.fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
			if n >= 0 {
				return Ok(n as usize);
			}
			let err = io::Error::last_os_error();
			// прерывание сигналом (например, Ctrl+C) — пробуем снова
			if err.kind() == io::ErrorKind::Interrupted {
				continue;
			}
			return Err(err);
		}
	}

	// Записывает IP-пакет на адаптер — ядро доставит его локальному
	// получателю по адресу назначения
	pub fn send(&self, packet: &[u8]) -> io::Result<()> {
		if packet.is_empty() || packet.len() > MAX_IP_PACKET {
			return Err(io::Error::new(io::ErrorKind::InvalidInput, "некорректный размер пакета"));
		}
		let mut sent = 0;
		while sent < packet.len() {
			let n = unsafe {
				libc::write(self.inner.fd.as_raw_fd(), packet[sent..].as_ptr().cast(), packet.len() - sent)
			};
			if n > 0 {
				sent += n as usize;
				continue;
			}
			let err = io::Error::last_os_error();
			if err.kind() == io::ErrorKind::Interrupted {
				continue;
			}
			return Err(err);
		}
		Ok(())
	}
}

// Открывает TUN-адаптер и возвращает его фактическое имя: если имя
// запрошено шаблоном (например, «hnet%d»), ядро подставит свой номер
fn open_tun(name: &str) -> io::Result<(OwnedFd, String)> {
	let fd = unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC, 0) };
	if fd < 0 {
		return Err(io::Error::last_os_error());
	}
	let mut ifr = IfReq {
		name: [0; 16],
		flags: IFF_TUN | IFF_NO_PI,
		_pad: [0; 22],
	};
	let bytes = name.as_bytes();
	if bytes.len() >= ifr.name.len() {
		unsafe { libc::close(fd) };
		return Err(io::Error::other("имя интерфейса слишком длинное"));
	}
	for (slot, byte) in ifr.name.iter_mut().zip(bytes) {
		*slot = *byte as libc::c_char;
	}
	let rc = unsafe { libc::ioctl(fd, TUNSETIFF, std::ptr::addr_of_mut!(ifr).cast::<libc::c_void>()) };
	if rc != 0 {
		let err = io::Error::last_os_error();
		unsafe { libc::close(fd) };
		return Err(err);
	}
	let actual = unsafe { CStr::from_ptr(ifr.name.as_ptr()) }.to_string_lossy().into_owned();
	Ok((unsafe { OwnedFd::from_raw_fd(fd) }, actual))
}