// ===== Общие настройки: интервалы, адреса, тексты служебных пакетов =====

use std::time::Duration;

/// Интервал опроса VK про анонсы цели (следим за лимитами: не чаще раза в 2–3 с).
pub const VK_POLL: Duration = Duration::from_secs(3);
/// Интервал keepalive (таймаут NAT ~90 с): внешние KA-пакеты шлются всегда,
/// а в живом соединении KA шлётся ещё и пиру (задача keepalive).
pub const KEEPALIVE_EVERY: Duration = Duration::from_secs(10);
/// Интервал HELLO во время пробивания NAT (в живом соединении HELLO нет).
pub const PUNCH_EVERY: Duration = Duration::from_millis(500);
/// Нет ответа за это время → попытка соединения провалена → автопереподключение.
pub const PUNCH_TIMEOUT: Duration = Duration::from_secs(15);
/// В живом соединении пир шлёт KA каждые KEEPALIVE_EVERY секунд (+ KACK
/// в ответ на наши KA). Нет его пакетов дольше этого времени → соединение
/// считаем умершим → переподключение.
pub const DEAD_TIMEOUT: Duration = Duration::from_secs(15);
/// Наша KA пиру не подтверждена KACK дольше этого времени → отправляем KA
/// снова: потерянный пакет не должен «убить» NAT-запись/соединение.
pub const KA_RETRY: Duration = Duration::from_secs(2);
/// Как часто перепроверять внешний адрес через STUN (только пока не соединены).
pub const STUN_RECHECK: Duration = Duration::from_secs(60);
/// Таймаут одного STUN-сервера (у библиотеки по умолчанию 10 с — слишком
/// долго подвешивает основной цикл; ответ обычно приходит за <1 с).
pub const STUN_TIMEOUT: Duration = Duration::from_secs(3);
/// Как часто логировать ошибки приёма (ICMP-шторм 10054 может
/// идти потоком при HELLO в мёртвый адрес — спамить лог незачем).
pub const RECV_ERR_LOG_EVERY: Duration = Duration::from_secs(30);
/// STUN-серверы для получения внешнего адреса: пробуем по очереди —
/// если первый тормозит/недоступен, уходим на следующий.
pub const STUN_SERVERS: [&str; 2] = ["stun.sipnet.ru:3478", "stun.l.google.com:19302"];
/// Адреса для keepalive: подходит любой внешний — пакет лишь освежает
/// NAT-запись. Ошибки (ICMP от мёртвых адресов) глотаем.
pub const KEEPALIVE_TARGETS: [&str; 3] = ["178.36.15.224:17888", "8.8.8.8:53", "1.1.1.1:53"];
/// Пакет рукопожатия: `HNET1|<ник>`.
pub const HELLO_PREFIX: &str = "HNET1|";
/// Keepalive-пакет пиру: освежает NAT-запись с обеих сторон.
pub const KA_TXT: &str = "KA";
/// Подтверждение KA: пир, получивший KA, отвечает KACK — значит, нашу KA
/// он получил и повторять не нужно.
pub const KACK_TXT: &str = "KACK";
/// Максимальная длина текстового сообщения чата (безопасный размер датаграммы).
pub const MAX_CHAT_BYTES: usize = 1200;