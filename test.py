import ctypes
from pathlib import Path


# 1. Загружаем библиотеку (в Windows можно указать путь к .dll)
lib = ctypes.CDLL(Path(R'vk_link\target\debug\holynet_link.dll'))

# 2. Указываем типы аргументов и возвращаемого значения (важно!)
lib.add.argtypes = [ctypes.c_int32, ctypes.c_int32]
lib.add.restype = ctypes.c_int32

# 3. Вызываем функцию
result = lib.add(5, 0)
print(result)
