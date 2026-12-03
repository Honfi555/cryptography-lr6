"""
ElGamal Encryption Algorithm Implementation
Асимметричный криптографический алгоритм Эль-Гамаля
"""

import random

from static import KEY_SIZE, SECRET_DATA


def is_prime(n: int, k: int = 5) -> bool:
	"""
	Проверка числа на простоту с использованием теста Миллера-Рабина

	Args:
		n: число для проверки
		k: количество раундов тестирования

	Returns:
		True если число вероятно простое, False иначе
	"""
	if n < 2:
		return False
	if n == 2 or n == 3:
		return True
	if n % 2 == 0:
		return False

	# Представляем n-1 как 2^r * d
	r, d = 0, n - 1
	while d % 2 == 0:
		r += 1
		d //= 2

	# Выполняем k раундов теста
	for _ in range(k):
		a = random.randint(2, n - 2)
		x = pow(a, d, n)

		if x == 1 or x == n - 1:
			continue

		for _ in range(r - 1):
			x = pow(x, 2, n)
			if x == n - 1:
				break
		else:
			return False

	return True


def generate_prime(bits: int = 256) -> int:
	"""
	Генерация простого числа заданной битовой длины

	Args:
		bits: количество бит

	Returns:
		простое число
	"""
	while True:
		p = random.randint(2 ** (bits - 1), 2 ** bits - 1)
		if is_prime(p):
			return p


def find_primitive_root(p: int) -> int:
	if p == 2:
		return 1
	phi = p - 1
	factors = []
	n = phi
	# быстрая факторизация в пределах разумного
	for i in range(2, min(int(n ** 0.5) + 1, 5000)):
		if n % i == 0:
			factors.append(i)
			while n % i == 0:
				n //= i
	if n > 1:
		factors.append(n)

	candidates = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41]
	for g in candidates:
		if all(pow(g, phi // f, p) != 1 for f in factors):
			return g
	# fallback: просто переберите до 1000 если вдруг не нашли
	for g in range(2, 1000):
		if all(pow(g, phi // f, p) != 1 for f in factors):
			return g
	return 2


class ElGamalKeys:
	"""Класс для хранения ключей ElGamal"""

	def __init__(self, p: int, g: int, private_key: int, public_key: int):
		self.p = p  # Простое число
		self.g = g  # Примитивный корень (генератор)
		self.private_key = private_key  # Закрытый ключ x
		self.public_key = public_key  # Открытый ключ h = g^x mod p

	def get_public_params(self) -> tuple:
		"""Возвращает публичные параметры (p, g, h)"""
		return self.p, self.g, self.public_key

	def get_private_key(self) -> int:
		"""Возвращает приватный ключ"""
		return self.private_key


def generate_keys(bits: int = 256) -> ElGamalKeys:
	"""
	Генерация пары ключей для алгоритма Эль-Гамаля

	Args:
		bits: размер простого числа p в битах

	Returns:
		объект ElGamalKeys со сгенерированными ключами
	"""
	print(f"Генерация ключей ({bits} бит)...")

	# 1. Генерируем большое простое число p
	p = generate_prime(bits)
	print(f"Простое число p: {p}")

	# 2. Находим примитивный корень g по модулю p
	g = find_primitive_root(p)
	print(f"Генератор g: {g}")

	# 3. Выбираем случайный закрытый ключ x: 1 < x < p-1
	x = random.randint(2, p - 2)
	print(f"Закрытый ключ x: {x}")

	# 4. Вычисляем открытый ключ h = g^x mod p
	h = pow(g, x, p)
	print(f"Открытый ключ h: {h}")

	return ElGamalKeys(p, g, x, h)


def encrypt(message: str, p: int, g: int, h: int) -> list:
	"""
	Шифрование сообщения с использованием алгоритма Эль-Гамаля

	Args:
		message: сообщение для шифрования
		p: простое число
		g: генератор
		h: открытый ключ

	Returns:
		список кортежей (c1, c2) - зашифрованные блоки
	"""
	print(f"\nШифрование сообщения: '{message}'")

	encrypted_blocks = []

	# Шифруем каждый символ отдельно
	for char in message:
		m = ord(char)  # Преобразуем символ в число

		# Проверяем, что сообщение меньше p
		if m >= p:
			raise ValueError(f"Символ '{char}' (код {m}) >= p ({p})")

		# Выбираем случайное k: 1 < k < p-1
		k = random.randint(2, p - 2)

		# Вычисляем c1 = g^k mod p
		c1 = pow(g, k, p)

		# Вычисляем c2 = m * h^k mod p
		c2 = (m * pow(h, k, p)) % p

		encrypted_blocks.append((c1, c2))

	print(f"Зашифровано {len(encrypted_blocks)} блоков")
	return encrypted_blocks


def decrypt(encrypted_blocks: list, x: int, p: int) -> str:
	"""
	Расшифрование сообщения с использованием алгоритма Эль-Гамаля

	Args:
		encrypted_blocks: список зашифрованных блоков (c1, c2)
		x: закрытый ключ
		p: простое число

	Returns:
		расшифрованное сообщение
	"""
	print(f"\nРасшифрование {len(encrypted_blocks)} блоков...")

	decrypted_message = []

	for c1, c2 in encrypted_blocks:
		# Вычисляем s = c1^x mod p
		s = pow(c1, x, p)

		# Вычисляем обратный элемент s^(-1) mod p
		# Используем малую теорему Ферма: s^(-1) = s^(p-2) mod p
		s_inv = pow(s, p - 2, p)

		# Восстанавливаем m = c2 * s^(-1) mod p
		m = (c2 * s_inv) % p

		# Преобразуем число обратно в символ
		decrypted_message.append(chr(m))

	result = ''.join(decrypted_message)
	print(f"Расшифрованное сообщение: '{result}'")
	return result


def encrypt_bytes(data: bytes, p: int, g: int, h: int) -> list:
	"""
	Шифрование байтовых данных

	Args:
		data: данные для шифрования
		p: простое число
		g: генератор
		h: открытый ключ

	Returns:
		список кортежей (c1, c2) - зашифрованные блоки
	"""
	encrypted_blocks = []

	for byte in data:
		if byte >= p:
			raise ValueError(f"Байт {byte} >= p ({p})")

		k = random.randint(2, p - 2)
		c1 = pow(g, k, p)
		c2 = (byte * pow(h, k, p)) % p

		encrypted_blocks.append((c1, c2))

	return encrypted_blocks


def decrypt_bytes(encrypted_blocks: list, x: int, p: int) -> bytes:
	"""
	Расшифрование байтовых данных

	Args:
		encrypted_blocks: список зашифрованных блоков
		x: закрытый ключ
		p: простое число

	Returns:
		расшифрованные данные
	"""
	decrypted_data = []

	for c1, c2 in encrypted_blocks:
		s = pow(c1, x, p)
		s_inv = pow(s, p - 2, p)
		m = (c2 * s_inv) % p
		decrypted_data.append(m)

	return bytes(decrypted_data)


if __name__ == "__main__":
	keys = generate_keys(bits=KEY_SIZE)

	# Получаем публичные параметры
	p, g, h = keys.get_public_params()
	x = keys.get_private_key()

	ciphertext = encrypt(SECRET_DATA, p, g, h)

	decrypted = decrypt(ciphertext, x, p)
	print(f"Открытое сообщение: '{SECRET_DATA}'")
	print(f"Шифротекст: '{ciphertext}'")
	print(f"Дешифрованное сообщение:     '{decrypted}'")
	print(f"Совпадение: {SECRET_DATA == decrypted}")
